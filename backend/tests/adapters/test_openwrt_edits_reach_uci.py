# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an OpenWrt write reports made is in UCI, and what the reads say is what runs.

Each test names its finding. The writes here answered "updated" or "created" while the
router kept the old value, wrote a section netifd ignores, or changed a value nobody
sent; the reads listed an instance as on that OpenWrt never starts. ``FakeUci`` holds the
sections as the router would, so the tests look at what is stored.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.base import AdapterResult
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.openwrt.client import OpenWRTAPIError
from tests.adapters.test_openwrt_section_identity import FakeUci

PUBLIC = "x" * 43 + "="


class _Router(FakeUci):
    """Answers the delete of a section it does not have as ubus does (4: not found)."""

    async def uci_delete(self, config: str, name: str) -> None:
        if name not in dict(self._named(config)):
            raise OpenWRTAPIError("not found", 4)
        await super().uci_delete(config, name)


def _openwrt(**packages: list[dict[str, Any]]) -> tuple[OpenWRTAdapter, FakeUci]:
    stored = {"firewall": [], "network": [], **packages}
    fake = _Router({name: [dict(s) for s in rows] for name, rows in stored.items()})
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = fake  # type: ignore[assignment]
    adapter._capabilities.update(wireguard=True, openvpn=True, sqm=True)
    adapter._capabilities_checked = True
    return adapter, fake


def _ok(result: AdapterResult) -> Any:
    assert result.success, result.error
    return result.data


def _refused(result: AdapterResult, fake: FakeUci, *words: str) -> None:
    assert not result.success
    assert fake.commits == [], "something was written before the refusal"
    for word in words:
        assert word in (result.error or "")


# ─── E263: whose DHCP server answers on the VLAN ─────────────────────────────


def _iface(name: str, device: str) -> dict[str, Any]:
    return {
        ".type": "interface",
        ".name": name,
        "device": device,
        "proto": "static",
        "ipaddr": "198.51.100.1",
        "netmask": "255.255.255.0",
    }


def _dhcp(name: str, interface: str, **options: str) -> dict[str, Any]:
    return {".type": "dhcp", ".name": name, "interface": interface, **options}


async def test_dhcp_on_an_interface_freesdn_did_not_make_is_refused() -> None:
    """E263: only a section named ``vlan30`` was looked for; ``iot`` on br-lan.30 went on
    handing out addresses beside the brain, and the step said DHCP was off."""
    adapter, fake = _openwrt(network=[_iface("iot", "br-lan.30")], dhcp=[_dhcp("iot", "iot")])
    result = await adapter.suppress_dhcp(30)
    _refused(result, fake, "iot", "did not create", "Nothing was changed")
    assert result.error_code == "DHCP_NOT_OURS"
    assert len(fake.packages["dhcp"]) == 1


@pytest.mark.parametrize("name", ["iot0", "br-lan.99"])
async def test_a_vlan_device_with_a_name_of_its_own_is_recognised(name: str) -> None:
    """E263: an 8021q device names its VLAN in ``vid``; only the tag in its name counted,
    so DHCP kept running there and the step said it was off."""
    device = {
        ".type": "device",
        ".name": "cfg0a0f15",
        "type": "8021q",
        "ifname": "br-lan",
        "vid": "30",
        "name": name,
    }
    adapter, fake = _openwrt(network=[device, _iface("iot", name)], dhcp=[_dhcp("iot", "iot")])
    result = await adapter.suppress_dhcp(30)
    _refused(result, fake, "iot", "did not create", "Nothing was changed")
    if name.endswith(".99"):
        _ok(await adapter.suppress_dhcp(99))  # the name says 99, the device carries 30
        assert len(fake.packages["dhcp"]) == 1


async def test_the_vlan_s_own_dhcp_section_is_removed() -> None:
    adapter, fake = _openwrt(
        network=[_iface("vlan30", "br-lan.30"), _iface("lan", "br-lan")],
        dhcp=[_dhcp("vlan30", "vlan30"), _dhcp("lan", "lan")],
    )
    _ok(await adapter.suppress_dhcp(30))
    assert [s["interface"] for s in fake.packages["dhcp"]] == ["lan"]


@pytest.mark.parametrize("off", [{"ignore": "1"}, {"dhcpv4": "disabled"}])
async def test_a_section_that_does_not_answer_is_no_reason_to_stop(off: dict[str, str]) -> None:
    adapter, fake = _openwrt(
        network=[_iface("iot", "br-lan.30")], dhcp=[_dhcp("iot", "iot", **off)]
    )
    _ok(await adapter.suppress_dhcp(30))
    assert len(fake.packages["dhcp"]) == 1


# ─── E269: WireGuard switches and emptied fields ─────────────────────────────


def _wg0(**options: Any) -> dict[str, Any]:
    return {
        ".type": "interface",
        ".name": "wg0",
        "proto": "wireguard",
        "private_key": "k",
        "listen_port": "51820",
        "addresses": ["10.9.0.1/24"],
        **options,
    }


def _peer(**options: Any) -> dict[str, Any]:
    return {
        ".type": "wireguard_wg0",
        ".name": "laptop",
        "description": "laptop",
        "public_key": PUBLIC,
        "endpoint_host": "vpn.example.com",
        "persistent_keepalive": "25",
        "allowed_ips": ["10.9.0.2/32"],
        **options,
    }


async def _ids(adapter: OpenWRTAdapter) -> tuple[str, str]:
    [server] = _ok(await adapter.get_wireguard_servers())["servers"]
    [peer] = _ok(await adapter.get_wireguard_peers())["peers"]
    return server["id"], peer["id"]


async def test_switching_a_wireguard_row_off_and_on_reaches_the_router() -> None:
    """E269: ``enabled`` was dropped, so the tunnel stayed up and the edit said done."""
    adapter, fake = _openwrt(network=[_wg0(), _peer()])
    server, peer = await _ids(adapter)
    _ok(await adapter.update_wireguard_server(server, {"enabled": False}))
    _ok(await adapter.update_wireguard_peer(peer, {"enabled": False}))
    assert [s.get("disabled") for s in fake.packages["network"]] == ["1", "1"]

    server, peer = await _ids(adapter)
    _ok(await adapter.update_wireguard_server(server, {"enabled": True}))
    _ok(await adapter.update_wireguard_peer(peer, {"enabled": True}))
    assert [s.get("disabled") for s in fake.packages["network"]] == [None, None]


async def test_an_edit_without_the_switch_leaves_it() -> None:
    adapter, fake = _openwrt(network=[_wg0(disabled="1"), _peer(disabled="1")])
    server, peer = await _ids(adapter)
    _ok(await adapter.update_wireguard_server(server, {"listen_port": 51821}))
    _ok(await adapter.update_wireguard_peer(peer, {"keepalive": 30}))
    assert [s.get("disabled") for s in fake.packages["network"]] == ["1", "1"]


async def test_a_peer_created_off_is_off() -> None:
    """E269: it came up at once."""
    adapter, fake = _openwrt(network=[_wg0()])
    body = {
        "name": "phone",
        "public_key": PUBLIC,
        "tunnel_address": "10.9.0.3/32",
        "server": "wg0",
        "enabled": False,
    }
    _ok(await adapter.create_wireguard_peer(body))
    assert fake.packages["network"][-1]["disabled"] == "1"


async def test_an_emptied_peer_field_is_removed() -> None:
    """E269: an empty value was skipped, so the old endpoint and keepalive stayed."""
    adapter, fake = _openwrt(network=[_wg0(), _peer()])
    _, peer = await _ids(adapter)
    _ok(
        await adapter.update_wireguard_peer(
            peer, {"endpoint_host": "", "persistent_keepalive": "", "allowed_ips": []}
        )
    )
    stored = fake.packages["network"][1]
    assert not {"endpoint_host", "persistent_keepalive", "allowed_ips"} & set(stored)
    assert stored["public_key"] == PUBLIC


async def test_a_peer_does_not_lose_its_public_key() -> None:
    adapter, fake = _openwrt(network=[_wg0(), _peer()])
    _, peer = await _ids(adapter)
    result = await adapter.update_wireguard_peer(peer, {"public_key": ""})
    _refused(result, fake, "public key")


async def test_a_peer_does_not_change_its_server_silently() -> None:
    """E537: an edit to another server answered updated and left the peer on its old one.
    UCI keeps a peer in a section of its server's type, so it cannot move: refused, and
    nothing of the edit is written. The server it is on, sent back, is no change."""
    wg1 = {**_wg0(), ".name": "wg1", "listen_port": "51821"}
    adapter, fake = _openwrt(network=[_wg0(), wg1, _peer()])
    servers = {s["name"]: s["id"] for s in _ok(await adapter.get_wireguard_servers())["servers"]}
    [peer] = _ok(await adapter.get_wireguard_peers())["peers"]
    for other in (servers["wg1"], "wg1"):
        result = await adapter.update_wireguard_peer(
            peer["id"], {"server": other, "persistent_keepalive": "30"}
        )
        _refused(result, fake, "from wg0 to wg1", "nothing was changed")
        assert fake.packages["network"][2]["persistent_keepalive"] == "25"
    _refused(await adapter.update_wireguard_peer(peer["id"], {"server": "wg9"}), fake, "wg9")
    for same in (servers["wg0"], "wg0"):
        _ok(
            await adapter.update_wireguard_peer(
                peer["id"], {"server": same, "persistent_keepalive": "30"}
            )
        )
    assert fake.packages["network"][2]["persistent_keepalive"] == "30"


async def test_disabled_zero_is_on() -> None:
    """E276: ``option disabled '0'`` (what LuCI writes) was read as off."""
    adapter, _ = _openwrt(network=[_wg0(disabled="0"), _peer(disabled="0")])
    [server] = _ok(await adapter.get_wireguard_servers())["servers"]
    [peer] = _ok(await adapter.get_wireguard_peers())["peers"]
    assert server["enabled"] is True and peer["enabled"] is True


# ─── E270: a port forward's emptied source limit ─────────────────────────────


def _forward() -> dict[str, Any]:
    return {
        ".type": "redirect",
        ".name": "web",
        "name": "web",
        "target": "DNAT",
        "src": "wan",
        "src_ip": "203.0.113.0/24",
        "src_dport": "8443",
        "dest_ip": "192.168.1.50",
        "dest_port": "443",
    }


async def _forward_id(adapter: OpenWRTAdapter) -> str:
    [row] = _ok(await adapter.get_port_forwards())["port_forwards"]
    return str(row["id"])


async def test_an_emptied_source_limit_is_removed() -> None:
    """E270: the forward kept answering only the old network, and the edit said done."""
    adapter, fake = _openwrt(firewall=[_forward()])
    _ok(await adapter.update_port_forward(await _forward_id(adapter), {"source_net": ""}))
    assert "src_ip" not in fake.packages["firewall"][0]


@pytest.mark.parametrize("body", [{"source_net": None}, {"target_port": "8080"}])
async def test_a_source_limit_that_was_not_sent_stays(body: dict[str, Any]) -> None:
    """The API fills a field nobody sent with None: that must not open the forward."""
    adapter, fake = _openwrt(firewall=[_forward()])
    _ok(await adapter.update_port_forward(await _forward_id(adapter), body))
    assert fake.packages["firewall"][0]["src_ip"] == "203.0.113.0/24"


# ─── E271: an SQM edit and the upload ────────────────────────────────────────


@pytest.mark.parametrize(
    ("upload", "after"), [("20000", "20000"), ("100000", "50000")], ids=["own", "same"]
)
async def test_the_one_bandwidth_leaves_another_upload_alone(upload: str, after: str) -> None:
    """E271: the page's edit always carries the download as ``bandwidth``; it was written
    to the upload of a 100/20 Mbit line too."""
    queue = {".type": "queue", "interface": "wan", "download": "100000", "upload": upload}
    adapter, fake = _openwrt(sqm=[queue])
    [pipe] = _ok(await adapter.get_shaper_pipes())["pipes"]
    edit = {"bandwidth": 50, "bandwidth_metric": "Mbit", "description": "line"}
    _ok(await adapter.update_shaper_pipe(pipe["id"], edit))
    stored = fake.packages["sqm"][0]
    assert (stored["download"], stored["upload"], stored["comment"]) == ("50000", after, "line")


# ─── E272: IPv6 static routes ────────────────────────────────────────────────


def _route(kind: str, target: str, gateway: str) -> dict[str, Any]:
    return {".type": kind, "interface": "lan", "target": target, "gateway": gateway}


_LAN = {".type": "interface", ".name": "lan", "proto": "static", "device": "br-lan"}


async def test_an_ipv6_network_is_written_as_route6() -> None:
    """E272: netifd reads ``config route`` as IPv4 only, so the route was reported created
    and never installed."""
    adapter, fake = _openwrt(network=[_LAN])
    body = {"network": "2001:db8:1::/48", "gateway": "2001:db8::1", "interface": "lan"}
    _ok(await adapter.create_static_route(body))
    _ok(
        await adapter.create_static_route(
            {"network": "198.51.100.0/24", "gateway": "192.0.2.1", "interface": "lan"}
        )
    )
    v6, v4 = fake.packages["network"][1:]
    assert (v6[".type"], v6["target"], v6["gateway"]) == (
        "route6",
        "2001:db8:1::/48",
        "2001:db8::1",
    )
    assert v4[".type"] == "route"


async def test_both_kinds_are_listed_edited_and_deleted() -> None:
    """E272: a ``route6`` made on the router was not listed, so not editable either."""
    adapter, fake = _openwrt(
        network=[
            _LAN,
            _route("route", "198.51.100.0/24", "192.0.2.1"),
            _route("route6", "2001:db8:1::/48", "2001:db8::1"),
        ]
    )
    rows = {r["target"]: r["id"] for r in _ok(await adapter.get_static_routes())["routes"]}
    assert set(rows) == {"198.51.100.0/24", "2001:db8:1::/48"}
    assert len(set(rows.values())) == 2

    _ok(await adapter.update_static_route(rows["2001:db8:1::/48"], {"gateway": "2001:db8::2"}))
    assert [s.get("gateway") for s in fake.packages["network"][1:]] == ["192.0.2.1", "2001:db8::2"]

    rows = {r["target"]: r["id"] for r in _ok(await adapter.get_static_routes())["routes"]}
    _ok(await adapter.delete_static_route(rows["2001:db8:1::/48"]))
    assert [s[".type"] for s in fake.packages["network"]] == ["interface", "route"]
    again = await adapter.delete_static_route(rows["2001:db8:1::/48"])
    assert not again.success and again.error_code == "NOT_FOUND"


async def test_a_route_does_not_change_its_address_family() -> None:
    """E272: the section's type decides it, and an edit cannot change a section's type."""
    adapter, fake = _openwrt(network=[_LAN, _route("route", "198.51.100.0/24", "192.0.2.1")])
    [row] = _ok(await adapter.get_static_routes())["routes"]
    result = await adapter.update_static_route(row["id"], {"network": "2001:db8:1::/48"})
    _refused(result, fake, "IPv4", "delete it and create it again")


# ─── E273: the firewall log's newest lines ───────────────────────────────────


async def test_the_firewall_log_is_the_newest_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    """E273: the log runs from old to new and the first ``limit`` lines were taken, so on
    a busy router the page stood still at the oldest ones."""
    adapter, _ = _openwrt()
    packet = "kernel: drop wan in: IN=eth1 OUT= SRC=192.0.2.7"
    lines = [{"message": f"{packet} ID={n}"} for n in range(10)] + [{"message": "sshd: login"}]

    async def log(limit: int = 100) -> AdapterResult:
        return AdapterResult.ok(data={"logs": lines, "count": len(lines)})

    monkeypatch.setattr(adapter, "get_system_log", log)
    shown = _ok(await adapter.get_firewall_log(limit=3))
    assert [e["message"] for e in shown["logs"]] == [f"{packet} ID={n}" for n in (7, 8, 9)]
    assert shown["count"] == 3


# ─── E274: DNS overrides dnsmasq cannot hold ─────────────────────────────────


@pytest.mark.parametrize("off", [False, "0", 0])
async def test_an_override_sent_off_is_refused_not_switched_on(off: Any) -> None:
    """E274: dnsmasq has no switch for one entry; a host override sent off was live."""
    adapter, fake = _openwrt(dhcp=[{".type": "dnsmasq", ".name": "main"}])
    host = {"hostname": "nas", "domain": "lan", "ip": "192.168.1.9", "enabled": off}
    _refused(await adapter.create_dns_override(host), fake, "switched off")
    domain = {"domain": "corp.example", "server": "192.0.2.53", "enabled": off}
    _refused(await adapter.create_dns_domain_override(domain), fake, "switched off")
    assert len(fake.packages["dhcp"]) == 1


async def test_a_host_name_from_another_domain_is_refused() -> None:
    """E274: ``nas.office`` with the domain ``lan`` was written without the domain."""
    adapter, fake = _openwrt(dhcp=[])
    body = {"hostname": "nas.office", "domain": "lan", "ip": "192.168.1.9"}
    _refused(await adapter.create_dns_override(body), fake, "nas.office", "lan")


@pytest.mark.parametrize("host", ["nas", "nas.lan"])
async def test_a_host_in_its_domain_is_written(host: str) -> None:
    adapter, fake = _openwrt(dhcp=[])
    body = {"hostname": host, "domain": "lan", "ip": "192.168.1.9", "enabled": True}
    _ok(await adapter.create_dns_override(body))
    [stored] = fake.packages["dhcp"]
    assert (stored["name"], stored["ip"]) == ("nas.lan", "192.168.1.9")


# ─── E276: what the router starts ────────────────────────────────────────────


@pytest.mark.parametrize(
    ("options", "on"),
    [({}, False), ({"enabled": "1"}, True), ({"enable": "1"}, True), ({"enabled": "0"}, False)],
    ids=["neither", "enabled", "enable", "off"],
)
async def test_an_openvpn_instance_is_on_only_when_the_router_starts_it(
    options: dict[str, str], on: bool
) -> None:
    """E276: OpenWrt starts an instance only with ``enabled`` on; one without was "on"."""
    row = {".type": "openvpn", ".name": "office", "dev": "tun0", **options}
    adapter, _ = _openwrt(openvpn=[row], network=[])
    [instance] = _ok(await adapter.get_openvpn_status())["instances"]
    [tunnel] = _ok(await adapter.get_vpn_status())["tunnels"]["openvpn"]
    assert (instance["enabled"], tunnel["enabled"]) == (on, on)


async def test_an_sqm_queue_without_the_switch_is_off() -> None:
    """E276: sqm-scripts start a queue only with ``enabled 1``."""
    adapter, _ = _openwrt(sqm=[{".type": "queue", "interface": "wan"}])
    [pipe] = _ok(await adapter.get_shaper_pipes())["pipes"]
    assert pipe["enabled"] is False


async def test_an_alias_without_a_description_loses_its_comment() -> None:
    """E276: the page's empty description went to rpcd as a null, which it refuses."""
    ipset = {".type": "ipset", ".name": "s", "name": "s", "comment": "old", "entry": ["192.0.2.1"]}
    adapter, fake = _openwrt(firewall=[ipset])
    sent: list[Any] = []
    write = fake.uci_set

    async def uci_set(config: str, name: str, values: dict[str, Any]) -> None:
        sent.extend(values.values())
        await write(config, name, values)

    fake.uci_set = uci_set  # type: ignore[method-assign]
    [alias] = _ok(await adapter.get_aliases())["aliases"]
    _ok(await adapter.update_alias(alias["id"], {"description": None}))
    assert None not in sent
    assert "comment" not in fake.packages["firewall"][0]
