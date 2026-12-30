# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt rows keep their identity when an earlier row is deleted.

libuci names an anonymous section ``cfg`` + its ordinal in the package + a hash
of its type, so the name is a position. Checked on the lab OpenWrt 25.12 box
(2026-12-04, a scratch config under /tmp): after deleting the first of
redirects a, b, c, redirect b took a's name ``cfg013837``. FreeSDN ids were made
from those names, so a stale id (a staged batch, a second tab, a delete in LuCI)
edited or deleted the next row. Domain overrides were numbered by their place
in dnsmasq's server list, with the same effect, and an id that matched nothing
rewrote the list unchanged and reported success.

``FakeUci`` names sections the way libuci does on every load.
"""

from __future__ import annotations

import base64
import zlib
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from app.adapters.base import AdapterResult
from app.adapters.openwrt.adapter import OpenWRTAdapter, is_positional_uci_name
from app.services.adapter_openwrt_firewall import GatewayOpenWrtFirewallService


class FakeUci:
    """UCI packages as ordered section lists, named like libuci on each read."""

    def __init__(self, packages: dict[str, list[dict[str, Any]]]) -> None:
        # Each section: {".type": t, ".name": name-or-None, **options}
        self.packages = packages
        self.commits: list[str] = []
        self.restarted: list[str] = []

    def _named(self, config: str) -> list[tuple[str, dict[str, Any]]]:
        out = []
        for ordinal, section in enumerate(self.packages[config], start=1):
            name = section.get(".name")
            if not name:
                type_hash = zlib.crc32(section[".type"].encode()) % (1 << 16)
                name = f"cfg{ordinal:02x}{type_hash:04x}"
            out.append((name, section))
        return out

    def _find(self, config: str, name: str) -> dict[str, Any]:
        for current, section in self._named(config):
            if current == name:
                return section
        raise AssertionError(f"no section {name} in {config}")

    async def uci_get_all(self, config: str) -> dict[str, Any]:
        values = {}
        for index, (name, section) in enumerate(self._named(config)):
            options = {k: v for k, v in section.items() if not k.startswith(".")}
            values[name] = {
                ".anonymous": not section.get(".name"),
                ".type": section[".type"],
                ".name": name,
                ".index": index,
                **options,
            }
        return {"values": values}

    async def uci_set(self, config: str, name: str, values: dict[str, Any]) -> None:
        section = self._find(config, name)
        for key, value in values.items():
            if value == "":
                section.pop(key, None)  # rpcd / libuci: an empty value deletes the option
            else:
                section[key] = value

    async def uci_delete(self, config: str, name: str) -> None:
        self.packages[config].remove(self._find(config, name))

    async def uci_add(
        self, config: str, section_type: str, name: str | None = None, *, values: dict[str, Any]
    ) -> dict:
        self.packages[config].append(
            {".type": section_type, **({".name": name} if name else {}), **values}
        )
        return {"section": self._named(config)[-1][0]}

    async def uci_commit(self, config: str) -> None:
        self.commits.append(config)

    async def restart_service(self, _service: str) -> None:
        return None

    async def reload_network(self) -> None:
        return None

    async def restart_interface(self, name: str) -> None:
        self.restarted.append(name)


def _redirect(name: str, port: str) -> dict[str, Any]:
    return {
        ".type": "redirect",
        "name": name,
        "target": "DNAT",
        "src": "wan",
        "src_dport": port,
        "dest_ip": "192.168.1.10",
    }


def _adapter(fake: FakeUci) -> OpenWRTAdapter:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = fake  # type: ignore[assignment]
    adapter._capabilities["wireguard"] = True
    adapter._capabilities_checked = True
    return adapter


def _rows(result: AdapterResult) -> list[dict[str, Any]]:
    assert result.success, result.error
    data = result.data
    if isinstance(data, list):
        return data
    (rows,) = [v for v in data.values() if isinstance(v, list)]
    return rows


async def _ids_by_name(adapter: OpenWRTAdapter) -> dict[str, str]:
    return {r["name"]: r["id"] for r in _rows(await adapter.get_port_forwards())}


def _names(fake: FakeUci, config: str = "firewall") -> list[str]:
    return [s.get("name", "") for s in fake.packages[config]]


def test_the_fake_renames_like_libuci() -> None:
    fake = FakeUci({"firewall": [_redirect("a", "1"), _redirect("b", "2"), _redirect("c", "3")]})
    before = [n for n, _ in fake._named("firewall")]
    fake.packages["firewall"].pop(0)
    after = [n for n, _ in fake._named("firewall")]
    assert after[0] == before[0]  # b now has a's name: a name is a position
    assert all(is_positional_uci_name(n) for n in before)


async def test_a_staged_batch_of_deletes_removes_the_rows_it_named() -> None:
    fake = FakeUci({"firewall": [_redirect("a", "1"), _redirect("b", "2"), _redirect("c", "3")]})
    adapter = _adapter(fake)
    ids = await _ids_by_name(adapter)
    # Both ids were read before either delete ran (a staged batch).
    assert (await adapter.delete_port_forward(ids["a"])).success
    assert (await adapter.delete_port_forward(ids["b"])).success
    assert _names(fake) == ["c"]


async def test_a_stale_id_does_not_reach_the_next_row() -> None:
    fake = FakeUci({"firewall": [_redirect("a", "1"), _redirect("b", "2")]})
    adapter = _adapter(fake)
    ids = await _ids_by_name(adapter)
    assert (await adapter.delete_port_forward(ids["a"])).success
    # a again (a second tab, a retry): b stays. The id does not say that a is gone, only
    # that no row is as a was (E1596).
    again = await adapter.delete_port_forward(ids["a"])
    assert not again.success and again.error_code == "NOT_FOUND"
    assert _names(fake) == ["b"]
    update = await adapter.update_port_forward(ids["a"], {"src_dport": "9999"})
    assert not update.success and update.error_code == "NOT_FOUND"
    assert fake.packages["firewall"][0]["src_dport"] == "2"


async def test_an_edit_reaches_its_row_after_an_earlier_delete() -> None:
    fake = FakeUci({"firewall": [_redirect("a", "1"), _redirect("b", "2"), _redirect("c", "3")]})
    adapter = _adapter(fake)
    ids = await _ids_by_name(adapter)
    assert (await adapter.delete_port_forward(ids["a"])).success
    result = await adapter.update_port_forward(ids["c"], {"src_dport": "3333"})
    assert result.success, result.error
    assert [(s["name"], s["src_dport"]) for s in fake.packages["firewall"]] == [
        ("b", "2"),
        ("c", "3333"),
    ]


async def test_a_row_changed_on_the_device_is_not_found() -> None:
    fake = FakeUci({"firewall": [_redirect("a", "1")]})
    adapter = _adapter(fake)
    ids = await _ids_by_name(adapter)
    fake.packages["firewall"][0]["src_dport"] = "2"  # edited in LuCI
    result = await adapter.update_port_forward(ids["a"], {"src_dport": "5"})
    assert not result.success and result.error_code == "NOT_FOUND"


async def test_identical_rows_have_distinct_ids_and_one_delete_removes_one() -> None:
    fake = FakeUci({"firewall": [_redirect("a", "1"), _redirect("a", "1")]})
    adapter = _adapter(fake)
    rows = _rows(await adapter.get_port_forwards())
    assert len({r["id"] for r in rows}) == 2
    assert (await adapter.delete_port_forward(rows[1]["id"])).success
    assert _names(fake) == ["a"]


async def test_a_named_section_keeps_its_name_id() -> None:
    fake = FakeUci({"firewall": [{**_redirect("a", "1"), ".name": "web"}]})
    adapter = _adapter(fake)
    (row,) = _rows(await adapter.get_port_forwards())
    fake.packages["firewall"][0]["src_dport"] = "2"
    result = await adapter.update_port_forward(row["id"], {"src_dport": "3"})
    assert result.success, result.error


# ─── firewall rules by raw section name ──────────────────────────────────────


def _rule(name: str, **extra: Any) -> dict[str, Any]:
    return {".type": "rule", "name": name, "target": "ACCEPT", **extra}


async def test_a_rule_is_not_deleted_by_its_position() -> None:
    fake = FakeUci({"firewall": [_rule("a"), _rule("b")]})
    adapter = _adapter(fake)
    positional = fake._named("firewall")[0][0]
    result = await adapter.delete_firewall_rule(positional)
    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    assert _names(fake) == ["a", "b"]


async def test_a_rule_is_deleted_by_its_id_or_its_own_name() -> None:
    fake = FakeUci({"firewall": [_rule("a"), _rule("b", **{".name": "allow_ssh"}), _rule("c")]})
    adapter = _adapter(fake)
    ids = {r["name"]: r["id"] for r in _rows(await adapter.get_firewall_rules())}
    assert (await adapter.delete_firewall_rule(ids["a"])).success
    assert (await adapter.delete_firewall_rule("allow_ssh")).success
    assert _names(fake) == ["c"]
    gone = await adapter.delete_firewall_rule(ids["a"])
    assert not gone.success and gone.error_code == "NOT_FOUND"


async def test_the_staged_path_refuses_a_positional_name_as_target() -> None:
    svc = GatewayOpenWrtFirewallService(MagicMock())
    client = MagicMock()
    client.get_firewall_rules = AsyncMock(
        return_value=AdapterResult.ok(data={"rules": [{"id": "ID-1", "uci_name": "cfg0592bd"}]})
    )
    client.delete_firewall_rule = AsyncMock(return_value=AdapterResult.ok())

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_adapter(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[assignment]
    svc._get_adapter = _get_adapter  # type: ignore[assignment]
    change = MagicMock(
        feature="openwrt.firewall.rule", operation="delete", payload={}, target_id="cfg0592bd"
    )
    with pytest.raises(Exception) as caught:
        await svc.build_applier(change)(change)
    assert getattr(caught.value, "status_code", None) == 404
    client.delete_firewall_rule.assert_not_awaited()


# ─── WireGuard ───────────────────────────────────────────────────────────────


async def test_a_wireguard_server_edit_finds_its_interface() -> None:
    fake = FakeUci(
        {
            "network": [
                {".type": "interface", ".name": "wg0", "proto": "wireguard", "listen_port": "51820"}
            ]
        }
    )
    adapter = _adapter(fake)
    (server,) = _rows(await adapter.get_wireguard_servers())
    result = await adapter.update_wireguard_server(server["id"], {"listen_port": 51821})
    assert result.success, result.error
    assert fake.packages["network"][0]["listen_port"] == "51821"


async def test_a_wireguard_server_shows_its_public_key_and_never_its_private_one() -> None:
    """UCI keeps only the interface's private key: the row carries the public key made
    from it (the brain import connects with it), "" for an interface with none yet."""
    key = X25519PrivateKey.generate()
    private = base64.b64encode(
        key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode()
    public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    fake = FakeUci(
        {
            "network": [
                {
                    ".type": "interface",
                    ".name": "wg0",
                    "proto": "wireguard",
                    "listen_port": "51820",
                    "private_key": private,
                },
                {".type": "interface", ".name": "wg1", "proto": "wireguard"},
            ]
        }
    )
    rows = {r["name"]: r for r in _rows(await _adapter(fake).get_wireguard_servers())}
    assert rows["wg0"]["public_key"] == public.decode()
    assert rows["wg1"]["public_key"] == ""
    assert private not in repr(rows)


async def test_wireguard_peers_keep_their_identity() -> None:
    peer = {".type": "wireguard_wg0", "public_key": "k1", "allowed_ips": ["10.9.0.2/32"]}
    fake = FakeUci(
        {
            "network": [
                {".type": "interface", ".name": "wg0", "proto": "wireguard"},
                dict(peer),
                {**peer, "public_key": "k2"},
            ]
        }
    )
    adapter = _adapter(fake)
    ids = {p["public_key"]: p["id"] for p in _rows(await adapter.get_wireguard_peers())}
    assert (await adapter.delete_wireguard_peer(ids["k1"])).success
    again = await adapter.delete_wireguard_peer(ids["k1"])
    assert not again.success and again.error_code == "NOT_FOUND"
    assert [s.get("public_key") for s in fake.packages["network"]] == [None, "k2"]


# ─── domain overrides ────────────────────────────────────────────────────────


def _dnsmasq(*servers: str) -> FakeUci:
    return FakeUci({"dhcp": [{".type": "dnsmasq", "server": list(servers)}]})


async def _domain_ids(adapter: OpenWRTAdapter) -> dict[str, str]:
    return {r["domain"]: r["id"] for r in _rows(await adapter.get_dns_domain_overrides())}


async def test_a_domain_override_edit_reaches_its_entry_after_a_delete() -> None:
    fake = _dnsmasq("/a.invalid/192.0.2.1", "/b.invalid/192.0.2.2", "192.0.2.53")
    adapter = _adapter(fake)
    ids = await _domain_ids(adapter)
    assert (await adapter.delete_dns_domain_override(ids["a.invalid"])).success
    result = await adapter.update_dns_domain_override(
        ids["b.invalid"], {"domain": "b.invalid", "server": "192.0.2.3@5353"}
    )
    assert result.success, result.error
    assert fake.packages["dhcp"][0]["server"] == ["/b.invalid/192.0.2.3#5353", "192.0.2.53"]


async def test_a_stale_domain_override_id_changes_nothing() -> None:
    fake = _dnsmasq("/a.invalid/192.0.2.1", "/b.invalid/192.0.2.2")
    adapter = _adapter(fake)
    ids = await _domain_ids(adapter)
    assert (await adapter.delete_dns_domain_override(ids["a.invalid"])).success
    update = await adapter.update_dns_domain_override(
        ids["a.invalid"], {"domain": "x.invalid", "server": "192.0.2.9"}
    )
    assert not update.success and update.error_code == "NOT_FOUND"
    again = await adapter.delete_dns_domain_override(ids["a.invalid"])
    assert not again.success and again.error_code == "NOT_FOUND"
    assert fake.packages["dhcp"][0]["server"] == ["/b.invalid/192.0.2.2"]


async def test_domain_override_entries_read_as_dnsmasq_writes_them() -> None:
    fake = _dnsmasq("/a.invalid/b.invalid/192.0.2.1#5353", "/local.invalid/", "/c.invalid/#")
    adapter = _adapter(fake)
    rows = _rows(await adapter.get_dns_domain_overrides())
    assert [(r["domain"], r["server"]) for r in rows] == [
        ("a.invalid/b.invalid", "192.0.2.1@5353"),
        ("c.invalid", "#"),
    ]
    # Written back unchanged.
    result = await adapter.update_dns_domain_override(rows[0]["id"], rows[0])
    assert result.success, result.error
    assert fake.packages["dhcp"][0]["server"][0] == "/a.invalid/b.invalid/192.0.2.1#5353"


@pytest.mark.parametrize(
    ("server", "shown"),
    [
        ("10.0.0.1@wg0", "10.0.0.1@wg0"),
        ("10.0.0.1#5353@wg0", "10.0.0.1@5353@wg0"),
        ("10.0.0.1@192.0.2.9#5353", "10.0.0.1@192.0.2.9@5353"),
        ("fd00::1#53", "fd00::1@53"),
    ],
)
async def test_a_domain_override_keeps_the_interface_it_asks_from(server: str, shown: str) -> None:
    """E1074: any edit of ``/corp/10.0.0.1@wg0`` wrote ``10.0.0.1#wg0``, a port that is no
    number."""
    fake = _dnsmasq(f"/corp.invalid/{server}")
    adapter = _adapter(fake)
    [row] = _rows(await adapter.get_dns_domain_overrides())
    assert row["server"] == shown
    result = await adapter.update_dns_domain_override(row["id"], {**row, "domain": "new.invalid"})
    assert result.success, result.error
    assert fake.packages["dhcp"][0]["server"] == [f"/new.invalid/{server}"]


@pytest.mark.parametrize(
    ("domain", "server"),
    [
        ("", "192.0.2.1"),
        ("a.invalid", ""),
        ("a.invalid\nserver=/x/", "192.0.2.1"),
        ("a.invalid", "192.0.2.1/32"),
        ("a.invalid//b", "192.0.2.1"),
        ("a invalid", "192.0.2.1"),
    ],
)
async def test_a_domain_override_that_dnsmasq_could_not_read_is_refused(domain, server) -> None:
    fake = _dnsmasq()
    adapter = _adapter(fake)
    result = await adapter.create_dns_domain_override({"domain": domain, "server": server})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert fake.packages["dhcp"][0]["server"] == []


async def test_without_dnsmasq_a_domain_override_is_not_supported() -> None:
    fake = FakeUci({"dhcp": []})
    adapter = _adapter(fake)
    result = await adapter.create_dns_domain_override(
        {"domain": "a.invalid", "server": "192.0.2.1"}
    )
    assert not result.success and result.error_code == "NOT_SUPPORTED"


async def test_a_wireguard_server_is_deleted_by_its_id_and_only_a_wireguard_one() -> None:
    """The delete looked the id up as a plain interface id while the WireGuard table
    makes it a "wireguard" one: every delete answered "nothing to delete" and the
    interface stayed on the router (the lab OpenWrt, 2026-12-09). Edits and deletes
    reach WireGuard interfaces only: an id made the same way for ``lan`` finds nothing
    (the edit used to change the LAN interface)."""
    fake = FakeUci(
        {
            "network": [
                {".type": "interface", ".name": "lan", "proto": "static", "ipaddr": "192.0.2.1"},
                {
                    ".type": "interface",
                    ".name": "wg0",
                    "proto": "wireguard",
                    "listen_port": "51820",
                },
            ]
        }
    )
    adapter = _adapter(fake)
    (server,) = _rows(await adapter.get_wireguard_servers())
    raw = await fake.uci_get_all("network")
    lan_id = adapter._section_ids(raw, "network", "wireguard", "interface")["lan"]

    edit = await adapter.update_wireguard_server(lan_id, {"listen_port": 51821})
    assert not edit.success and edit.error_code == "NOT_FOUND"
    gone = await adapter.delete_wireguard_server(lan_id)
    assert not gone.success and gone.error_code == "NOT_FOUND"
    assert fake.packages["network"][0] == {
        ".type": "interface",
        ".name": "lan",
        "proto": "static",
        "ipaddr": "192.0.2.1",
    }

    deleted = await adapter.delete_wireguard_server(server["id"])
    assert deleted.success and not (deleted.data or {}).get("already_absent"), deleted
    assert [s[".name"] for s in fake.packages["network"]] == ["lan"]
    assert fake.commits == ["network"]


async def test_a_wireguard_server_with_peers_is_not_deleted() -> None:
    """A peer is a ``wireguard_<interface>`` section: UCI keeps it when the interface
    goes and hands it to the next interface of that name."""
    fake = FakeUci(
        {
            "network": [
                {
                    ".type": "interface",
                    ".name": "wg0",
                    "proto": "wireguard",
                    "listen_port": "51820",
                },
                {".type": "wireguard_wg0", "public_key": "cGVlcg==", "description": "p"},
            ]
        }
    )
    adapter = _adapter(fake)
    (server,) = _rows(await adapter.get_wireguard_servers())

    refused = await adapter.delete_wireguard_server(server["id"])

    assert not refused.success and refused.error_code == "CONFLICT"
    assert "1 peer(s)" in refused.error and "Nothing was changed" in refused.error
    assert len(fake.packages["network"]) == 2 and fake.commits == []


class _NetifdUci(FakeUci):
    """A router that also answers which protocols netifd knows."""

    def __init__(self, handlers: dict[str, Any] | Exception) -> None:
        super().__init__({"network": []})
        self.handlers = handlers

    async def call(self, path: str, method: str, params: Any = None) -> dict[str, Any]:
        assert (path, method) == ("network", "get_proto_handlers")
        if isinstance(self.handlers, Exception):
            raise self.handlers
        return self.handlers


@pytest.mark.parametrize(
    ("handlers", "made"),
    [
        ({"dhcp": {}, "dhcpv6": {}, "static": {}}, False),
        ({"static": {}, "wireguard": {}}, True),
        (PermissionError("permission denied: network.get_proto_handlers"), True),
    ],
    ids=["netifd-without-wireguard", "netifd-with-wireguard", "cannot-tell"],
)
async def test_a_wireguard_interface_is_made_only_where_it_can_come_up(handlers, made) -> None:
    """netifd loads its protocol handlers when it starts: with wireguard-tools installed
    after that, the interface FreeSDN reported "created" stayed down with NO_DEVICE (the
    lab OpenWrt, 2026-12-09). Refused then, with the fix; a router that does not answer
    the question is not blocked."""
    fake = _NetifdUci(handlers)
    adapter = _adapter(fake)

    result = await adapter.create_wireguard_server({"name": "wg1", "listen_port": 51820})

    assert result.success is made, result
    if made:
        assert [s[".name"] for s in fake.packages["network"]] == ["wg1"]
        # fw4 refuses traffic from an interface of no zone (the lab OpenWrt answered
        # FreeSDN's own tunnel with "port unreachable"): the result says so.
        assert "no firewall zone" in result.message and "51820/udp" in result.message
    else:
        assert "service network restart" in result.error and "Nothing was changed" in result.error
        assert fake.packages["network"] == [] and fake.commits == []


async def test_a_wireguard_peer_change_reaches_the_running_interface() -> None:
    """netifd's reload compares the interface's own options, and a peer is a section
    of its own: the peer FreeSDN reported created never reached the running interface
    on the lab OpenWrt (``wg show`` listed none) until the interface went down and up.
    Every peer create, edit and delete now sets its interface up again."""
    fake = FakeUci({"network": [{".type": "interface", ".name": "wg0", "proto": "wireguard"}]})
    adapter = _adapter(fake)
    peer = {"name": "p", "public_key": "cGVlcg==", "tunnel_address": "198.18.41.2/32"}

    made = await adapter.create_wireguard_peer(peer)
    assert made.success, made.error
    (row,) = _rows(await adapter.get_wireguard_peers())
    edited = await adapter.update_wireguard_peer(row["id"], {**peer, "keepalive": 25})
    assert edited.success, edited.error
    (row,) = _rows(await adapter.get_wireguard_peers())
    gone = await adapter.delete_wireguard_peer(row["id"])
    assert gone.success and not (gone.data or {}).get("already_absent"), gone

    assert fake.restarted == ["wg0", "wg0", "wg0"]


async def test_a_peer_change_the_router_does_not_apply_says_so() -> None:
    """An ACL without netifd's interface down and up: the peer is saved and the
    answer says the running interface still has the previous peers."""

    class _NoRestart(FakeUci):
        async def restart_interface(self, name: str) -> None:
            raise PermissionError("OpenWRT permission denied: network.interface.down")

    fake = _NoRestart({"network": [{".type": "interface", ".name": "wg0", "proto": "wireguard"}]})
    adapter = _adapter(fake)

    result = await adapter.create_wireguard_peer({"name": "p", "public_key": "cGVlcg=="})

    assert not result.success and result.error_code == "INTERFACE_NOT_RESTARTED"
    assert "saved on the router" in result.error and "previous peers" in result.error
    assert fake.commits == ["network"] and len(fake.packages["network"]) == 2
