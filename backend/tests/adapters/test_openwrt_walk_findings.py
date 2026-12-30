# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a walk over the OpenWrt pages on a real router found (lab 25.12, 2026-12-29).

The answers of the router below are the lab router's own, with documentation addresses in
place of its networks and made-up keys.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import AdapterResult
from app.adapters.openwrt.adapter import OpenWRTAdapter
from tests.adapters.test_openwrt_edits_reach_uci import _dhcp, _iface, _ok, _openwrt, _refused
from tests.adapters.test_openwrt_section_identity import FakeUci, _redirect

KEY_A, KEY_B = "A" * 43 + "=", "B" * 43 + "="


# ---- E1596: a delete by an id the router has no longer ---------------------------


def _packages() -> dict[str, list[dict[str, Any]]]:
    return {
        "firewall": [
            {".type": "rule", "name": "n9", "src": "wan", "proto": "tcp", "target": "DROP"},
            _redirect("n9", "8443"),
            {
                ".type": "redirect",
                "name": "n9-snat",
                "target": "SNAT",
                "src": "lan",
                "dest": "wan",
                "src_dip": "203.0.113.9",
            },
            {".type": "ipset", "name": "n9set", "match": "src_net", "entry": ["192.0.2.0/24"]},
        ],
        "network": [
            _iface("lan", "br-lan"),
            {
                ".type": "route",
                "interface": "lan",
                "target": "203.0.113.0/24",
                "gateway": "198.51.100.9",
            },
            {".type": "interface", ".name": "wg0", "proto": "wireguard", "listen_port": "51820"},
            {
                ".type": "wireguard_wg0",
                "public_key": KEY_A,
                "description": "n9",
                "allowed_ips": ["192.0.2.9/32"],
            },
        ],
        "dhcp": [
            {".type": "dnsmasq", ".name": "main", "server": ["/n9.example/192.0.2.53"]},
            {".type": "domain", "name": "n9.example", "ip": "198.51.100.20"},
            {
                ".type": "host",
                "name": "n9",
                "mac": "02:00:5E:00:53:09",
                "ip": "198.51.100.21",
            },
        ],
    }


def _set(config: str, place: int, **options: Any) -> Callable[[FakeUci], None]:
    return lambda fake: fake.packages[config][place].update(options)


ROWS: list[tuple[str, str, str, Callable[[FakeUci], None], str]] = [
    ("get_firewall_rules", "rules", "delete_firewall_rule",
     _set("firewall", 0, proto="udp"), "firewall rule"),
    ("get_port_forwards", "port_forwards", "delete_port_forward",
     _set("firewall", 1, src_dport="9443"), "port forward"),
    ("get_source_nat_rules", "rules", "delete_source_nat_rule",
     _set("firewall", 2, src_dip="203.0.113.10"), "source NAT rule"),
    ("get_aliases", "aliases", "delete_alias",
     _set("firewall", 3, entry=["192.0.2.0/25"]), "alias"),
    ("get_static_routes", "routes", "delete_static_route",
     _set("network", 1, gateway="198.51.100.8"), "static route"),
    ("get_wireguard_peers", "peers", "delete_wireguard_peer",
     _set("network", 3, allowed_ips=["192.0.2.10/32"]), "WireGuard peer"),
    ("get_wireguard_servers", "servers", "delete_wireguard_server",
     lambda fake: fake.packages["network"].pop(2), "WireGuard interface"),
    ("get_dns_overrides", "overrides", "delete_dns_override",
     _set("dhcp", 1, ip="198.51.100.22"), "DNS override"),
    ("get_dns_domain_overrides", "domain_overrides", "delete_dns_domain_override",
     _set("dhcp", 0, server=["/n9.example/192.0.2.54"]), "DNS domain override"),
    ("get_dhcp_static_mappings", "static_mappings", "delete_dhcp_static_mapping",
     _set("dhcp", 2, ip="198.51.100.23"), "DHCP reservation"),
]  # fmt: skip
ROW_IDS = [delete.removeprefix("delete_") for _, _, delete, _, _ in ROWS]


@pytest.mark.parametrize(("read", "key", "delete", "change", "what"), ROWS, ids=ROW_IDS)
async def test_a_delete_of_a_row_changed_on_the_router_is_no_success(
    read: str, key: str, delete: str, change: Callable[[FakeUci], None], what: str
) -> None:
    """E1596: the id is made from what the row holds. A rule changed on the router after the
    list was loaded was answered "not found, nothing to delete" as a success, and stayed."""
    adapter, fake = _openwrt(**_packages())
    [row] = _ok(await getattr(adapter, read)())[key]
    change(fake)
    left = {config: [dict(s) for s in rows] for config, rows in fake.packages.items()}

    result = await getattr(adapter, delete)(row["id"])

    _refused(result, fake, f"This {what} was changed or deleted", "nothing was deleted")
    assert "Load the list again" in str(result.error)
    assert result.error_code == "NOT_FOUND"
    assert fake.packages == left


@pytest.mark.parametrize(("read", "key", "delete", "change", "what"), ROWS, ids=ROW_IDS)
async def test_a_delete_the_router_did_not_make_is_no_success(
    monkeypatch: pytest.MonkeyPatch,
    read: str,
    key: str,
    delete: str,
    change: Callable[[FakeUci], None],
    what: str,
) -> None:
    """E1596: a delete is looked at afterwards. Its answer alone was taken for it."""
    adapter, fake = _openwrt(**_packages())
    [row] = _ok(await getattr(adapter, read)())[key]
    if delete == "delete_wireguard_server":
        fake.packages["network"].pop(3)  # an interface with peers is refused before
    # The router answers and keeps what it has.
    monkeypatch.setattr(fake, "uci_delete", AsyncMock())
    monkeypatch.setattr(fake, "uci_set", AsyncMock())

    result = await getattr(adapter, delete)(row["id"])

    assert not result.success and result.error_code == "UCI_DELETE_FAILED"
    assert what in str(result.error) and "still has it" in str(result.error)


async def test_one_of_two_rows_alike_is_deleted() -> None:
    """E1596: the read after the delete counts: the one left is no failure."""
    twin = _redirect("n9", "8443")
    adapter, fake = _openwrt(firewall=[twin, twin])
    first, _ = _ok(await adapter.get_port_forwards())["port_forwards"]
    done = await adapter.delete_port_forward(first["id"])
    assert done.success and done.message == "Port forward deleted"
    assert fake.packages["firewall"] == [twin]


async def test_a_staged_delete_finds_its_row_again_by_the_id() -> None:
    """E1596: the staged apply hands over the section name it read, a position: with a row
    before it gone in between, it named the next one, and that was deleted."""
    adapter, fake = _openwrt(
        firewall=[_redirect("a", "1"), _redirect("b", "2"), _redirect("c", "3")]
    )
    rows = {r["name"]: r for r in _ok(await adapter.get_port_forwards())["port_forwards"]}
    fake.packages["firewall"].pop(0)
    _ok(await adapter.delete_port_forward(rows["b"]["id"], uci_name=rows["b"]["uci_name"]))
    assert [s["name"] for s in fake.packages["firewall"]] == ["c"]


async def test_a_vlan_under_another_name_is_not_passed_over() -> None:
    """E1596: FreeSDN's own VLAN is found by the name FreeSDN gave it, so absent is absent.
    The same tag on an interface of the router's own was answered "nothing to delete"."""
    adapter, fake = _openwrt(network=[_iface("iot", "br-lan.30")], dhcp=[])
    done = await adapter.delete_vlan_interface(30)
    assert done.success and done.data["already_absent"] is True
    assert "iot" in str(done.message) and "was left" in str(done.message)
    # That one is not the run's, which stayed "distributed" for it (review of 12-29).
    assert done.data["not_its_own"] is True
    assert fake.commits == []


# ---- The running router, answered as the lab router does ------------------------


class _Ubus:
    """``_raw_call`` of the client: what the router answers to each ubus call."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __call__(self, path: str, method: str, params: dict[str, Any] | None = None) -> Any:
        self.calls.append((f"{path}.{method}", params or {}))
        answer = self.answers.get(f"{path}.{method}", {})
        if callable(answer):
            answer = answer(params or {})
        if isinstance(answer, Exception):
            raise answer
        return answer


def _router(**answers: Any) -> tuple[OpenWRTAdapter, _Ubus]:
    ubus = _Ubus({name.replace("__", "."): answer for name, answer in answers.items()})
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api._ensure_session = AsyncMock()  # type: ignore[method-assign]
    adapter._api._raw_call = ubus  # type: ignore[method-assign, assignment]
    adapter._capabilities.update(wireguard=True)
    adapter._capabilities_checked = True
    return adapter, ubus


def _denied() -> Exception:
    from app.adapters.exceptions import AdapterAuthenticationError

    return AdapterAuthenticationError("PERMISSION_DENIED")


# ---- E1599: the firewall's lines in the log --------------------------------------

PACKET = (
    "IN=eth1 OUT= MAC=02:00:5e:00:53:01 SRC=192.0.2.7 DST=192.0.2.55 LEN=32 TOS=0x00 "
    "PREC=0x00 TTL=1 ID=0 DF PROTO=2"
)
FORWARDED = "IN=br-lan OUT=eth1 SRC=198.51.100.7 DST=203.0.113.9 LEN=60 PROTO=TCP SPT=1 DPT=25"
FIREWALL_LINES = [
    f"[ 4726.725530] reject wan in: {PACKET}",
    f"[ 4727.725530] drop wan invalid ct state: {FORWARDED}",
    f"[ 4728.725530] MSSFIX wan out: {FORWARDED}",
    f"[ 4729.725530] n9 my own words {FORWARDED}",
]
OTHER_LINES = [
    (30, "dnsmasq[1]: compile time options: no-nftset no-ACCEPT"),
    (30, "firewall: REJECT rule skipped"),
    (6, "[    5.725530] nf_tables: nft REJECT module loaded"),
    (30, f"collector[7]: seen {PACKET}"),
    (30, f"logger: kernel: quoted {PACKET}"),
]


async def test_the_firewall_log_shows_the_lines_fw4_writes() -> None:
    """E1599: fw4 writes "reject wan in: IN=..", with no word the filter knew; the page was
    empty of them and showed dnsmasq's "no-nftset" line."""
    lines = [(4, FIREWALL_LINES[0]), *OTHER_LINES, *((4, m) for m in FIREWALL_LINES[1:])]
    lines += [(30, f"n9d: line {n}") for n in range(900)]  # as on the lab router
    log = [
        {"msg": msg, "id": n, "priority": priority, "source": 0, "time": 1798500000000 + n}
        for n, (priority, msg) in enumerate(lines)
    ]
    adapter, _ = _router(log__read=lambda params: {"log": log[-params["lines"] :]})
    shown = _ok(await adapter.get_firewall_log(limit=100))
    assert [entry["message"] for entry in shown["logs"]] == FIREWALL_LINES
    newest = _ok(await adapter.get_firewall_log(limit=2))
    assert [entry["message"] for entry in newest["logs"]] == FIREWALL_LINES[-2:]


async def test_a_log_read_as_text_shows_them_too() -> None:
    """E1599: a router without logd's list answers the lines of ``logread``."""
    when = "Tue Dec 29 09:46:05 2026"
    kernel = [f"{when} kern.warn kernel: {line}" for line in FIREWALL_LINES]
    others = [f"{when} daemon.info {line}" for _, line in OTHER_LINES if "kernel" not in line]
    adapter, _ = _router(log__read={"log": "\n".join([*kernel, *others])})
    shown = _ok(await adapter.get_firewall_log(limit=100))
    assert [entry["message"] for entry in shown["logs"]] == kernel


# ---- E1602: services -------------------------------------------------------------

PROCD = {
    "cron": {},
    "dnsmasq": {"instances": {"cfg01411c": {"running": True, "pid": 27429, "term_timeout": 5}}},
    "firewall": {},
    "n9crashed": {"instances": {"n9": {"running": False, "exit_code": 1, "respawn": {}}}},
    "urandom_seed": {"instances": {"urandom_seed": {"running": False, "exit_code": 0}}},
}
INIT = {
    "boot": {"start": 10, "stop": 90, "enabled": True},
    "cron": {"start": 50, "enabled": True, "running": False},
    "dnsmasq": {"start": 19, "enabled": True, "running": True},
    "firewall": {"start": 19, "enabled": True, "running": False},
    "sysctl": {"start": 11, "enabled": True},
    "sysntpd": {"start": 98, "enabled": True, "running": False},
}


async def test_a_stopped_service_stays_and_the_firewall_is_not_called_stopped() -> None:
    """E1602: a service that was stopped left the list, with the button that starts it; and
    the firewall, whose rules were loaded, always read as stopped."""
    adapter, _ = _router(service__list=PROCD, rc__list=INIT)
    got = _ok(await adapter.get_services())
    assert {s["name"]: (s["status"], s["running"]) for s in got["services"]} == {
        "cron": ("loaded", False),
        "dnsmasq": ("running", True),
        "firewall": ("loaded", False),
        "n9crashed": ("stopped", False),
        "sysntpd": ("stopped", False),
        "urandom_seed": ("loaded", False),
    }
    assert got["count"] == 6
    assert set(got["services"][0]) == {"name", "status", "running", "instances", "actions"}
    # E1625: what a button could only fail at is not offered.
    actions = {s["name"]: s["actions"] for s in got["services"]}
    assert actions["dnsmasq"] == ["start", "restart", "stop"]
    assert actions["n9crashed"] == actions["urandom_seed"] == []
    for name in ("network", "uhttpd"):  # they carry FreeSDN's own connection
        assert (await adapter.stop_service(name)).error_code == "SERVICE_NOT_ALLOWED"


async def test_a_login_without_the_init_scripts_still_sees_the_services() -> None:
    """E1602: ``rc list`` is a grant of its own; without it the running ones are shown."""
    adapter, _ = _router(service__list=PROCD, rc__list=_denied())
    got = _ok(await adapter.get_services())
    assert {s["name"]: s["status"] for s in got["services"]}["firewall"] == "loaded"
    assert got["count"] == 5


# ---- E1604: reads that showed none or too few ------------------------------------


async def test_the_package_list_is_the_whole_one() -> None:
    """E1604: without ``all`` rpcd leaves out what came as a dependency, 53 of 205; with
    WireGuard's tools installed that way, WireGuard read as not installed."""

    def listed(params: dict[str, Any]) -> dict[str, Any]:
        asked_for = {"luci-proto-wireguard": "26.1"}
        more = {"wireguard-tools": "1.0", "kmod-wireguard": "6.12", "libopenssl3": "3.5"}
        return {"packages": {**asked_for, **(more if params.get("all") is True else {})}}

    adapter, _ = _router(**{"rpc-sys.packagelist": listed})
    adapter._capabilities_checked = False
    assert _ok(await adapter.get_installed_packages())["count"] == 4
    assert await adapter._has("wireguard") is True


TRACKED = {
    "result": [
        {
            "bytes": 304,
            "packets": 4,
            "layer3": "ipv4",
            "layer4": "udp",
            "timeout": 55,
            "src": "198.51.100.7",
            "dst": "203.0.113.53",
            "sport": 40000,
            "dport": 53,
            "mark": "0",
            "zone": "0",
            "use": "2",
        },
        {
            "bytes": 96,
            "packets": 1,
            "layer3": "ipv6",
            "layer4": "tcp",
            "timeout": 7200,
            "src": "2001:db8::7",
            "dst": "2001:db8::55",
            "sport": 50000,
            "dport": 22,
        },
    ]
}


def _counted(params: dict[str, Any]) -> dict[str, Any]:
    return {"data": "47\n" if params["path"].endswith("_count") else "15360\n"}


async def test_the_connections_are_listed() -> None:
    """E1604: the diagnostics page said 47 connections and listed none."""
    adapter, _ = _router(luci__getConntrackList=TRACKED, file__read=_counted)
    got = _ok(await adapter.get_connections())
    assert got["connections"] == [
        {
            "protocol": "udp",
            "source": "198.51.100.7:40000",
            "destination": "203.0.113.53:53",
            "bytes": 304,
            "packets": 4,
            "expires_in": "55",
        },
        {
            "protocol": "tcp",
            "source": "[2001:db8::7]:50000",
            "destination": "[2001:db8::55]:22",
            "bytes": 96,
            "packets": 1,
            "expires_in": "7200",
        },
    ]
    assert (got["count"], got["max"], got["truncated"]) == (2, 15360, False)


async def test_connections_that_are_only_counted_say_that_rows_are_missing() -> None:
    """E1604: a login without LuCI's list keeps the number, and it is not shown as all."""
    adapter, _ = _router(luci__getConntrackList=_denied(), file__read=_counted)
    got = _ok(await adapter.get_connections())
    assert (got["connections"], got["count"], got["truncated"]) == ([], 47, True)


def _wg_tables(now: int) -> dict[str, str]:
    return {
        "latest-handshakes": f"wg0\t{KEY_A}\t{now - 30}\nwg0\t{KEY_B}\t0\n",
        "transfer": f"wg0\t{KEY_A}\t1200\t3400\nwg0\t{KEY_B}\t0\t148\n",
        "endpoints": f"wg0\t{KEY_A}\t203.0.113.7:51820\nwg0\t{KEY_B}\t(none)\n",
    }


WG_NETWORK = {
    "values": {
        "wg0": {
            ".type": "interface",
            ".name": "wg0",
            ".anonymous": False,
            ".index": 0,
            "proto": "wireguard",
            "listen_port": "51820",
        },
        "cfg02a1b2": {
            ".type": "wireguard_wg0",
            ".name": "cfg02a1b2",
            ".anonymous": True,
            ".index": 1,
            "public_key": KEY_A,
            "description": "n9 site",
        },
    }
}


async def test_the_wireguard_handshakes_are_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """E1604: the list was always empty, so a tunnel that worked looked like one that never
    came up. ``wg show all dump`` would print the private keys: it is never asked for."""
    import time

    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: True)
    now = int(time.time())
    tables = _wg_tables(now)
    adapter, ubus = _router(
        file__exec=lambda params: {"code": 0, "stdout": tables[params["params"][2]]},
        uci__get=WG_NETWORK,
    )
    got = _ok(await adapter.get_wireguard_handshakes())
    assert got == {
        "handshakes": [
            {
                "peer": "n9 site",
                "public_key": KEY_A,
                "interface": "wg0",
                "endpoint": "203.0.113.7:51820",
                "latest_handshake": now - 30,
                "transfer_rx": 1200,
                "transfer_tx": 3400,
                "status": "online",
            },
            {
                "peer": KEY_B,
                "public_key": KEY_B,
                "interface": "wg0",
                "endpoint": "",
                "latest_handshake": 0,
                "transfer_rx": 0,
                "transfer_tx": 148,
                "status": "offline",
            },
        ],
        "count": 2,
    }
    asked = [params for name, params in ubus.calls if name == "file.exec"]
    assert [p["command"] for p in asked] == ["/usr/bin/wg"] * 3
    assert [p["params"] for p in asked] == [["show", "all", what] for what in tables]


async def test_handshakes_the_login_may_not_read_are_not_an_empty_list() -> None:
    """E1604: rpcd refuses a command its ACL file does not name. That is said, with what to
    do, and the tunnel check judges nothing by it (E1387)."""
    adapter, _ = _router(file__exec=_denied())
    result = await adapter.get_wireguard_handshakes()
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert "/usr/bin/wg" in str(result.error) and "ACL" in str(result.error)


async def test_a_wireguard_server_names_its_peers() -> None:
    """E1604: the brain's VPN list reads ``peers`` and showed every server with none."""
    adapter, _ = _router(uci__get=WG_NETWORK)
    [server] = _ok(await adapter.get_wireguard_servers())["servers"]
    assert server["peers"] == [KEY_A]


# ---- E1605: entries the router cannot work with ----------------------------------

MAC = "02:00:5E:00:53:09"


def _hosts(*hosts: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    second = {**_iface("iot", "br-lan.30"), "ipaddr": "192.0.2.1"}
    return {
        "network": [_iface("lan", "br-lan"), second],
        "dhcp": [{".type": "host", **host} for host in hosts],
    }


TV = {"name": "n9-tv", "mac": MAC, "ip": "198.51.100.21"}


@pytest.mark.parametrize(
    ("mapping", "code", "words"),
    [
        (
            {"mac": "02:00:5E:00:53:0A", "ip": "198.51.100.21"},
            "CONFLICT",
            ["198.51.100.21 is already reserved for n9-tv", "does not start"],
        ),
        (
            {"mac": MAC.lower(), "ip": "198.51.100.22"},
            "CONFLICT",
            ["already has 198.51.100.21 reserved in the same network"],
        ),
        (
            {"mac": "02:00:5E:00:53:0A", "ip": "203.0.113.5"},
            "INVALID_CONFIG",
            ["203.0.113.5 is in none of the router's networks", "198.51.100.0/24", "192.0.2.0/24"],
        ),
        ({"mac": "02:00:5E", "ip": "198.51.100.22"}, "INVALID_CONFIG", ["not a MAC address"]),
        (
            {"mac": "02:00:5E:00:53:0A", "ip": "198.51.100.22", "hostname": "n9 tv"},
            "INVALID_CONFIG",
            ["not a host name"],
        ),
    ],
    ids=["same-address", "same-mac", "outside", "bad-mac", "bad-name"],
)
async def test_a_reservation_the_router_cannot_use_is_refused(
    mapping: dict[str, Any], code: str, words: list[str]
) -> None:
    """E1605: each was written. With the first, the fourth and the fifth dnsmasq does not
    start (``dnsmasq --test`` on the lab router), and the network has no DHCP and no DNS."""
    adapter, fake = _openwrt(**_hosts(TV))
    result = await adapter.create_dhcp_static_mapping({"hostname": "n9-new", **mapping})
    _refused(result, fake, *words, "Nothing was changed")
    assert result.error_code == code
    assert len(fake.packages["dhcp"]) == 1


async def test_an_edit_does_not_make_two_reservations_for_one_address() -> None:
    """E1605: the edit as well as the create."""
    other = {"name": "n9-pc", "mac": "02:00:5E:00:53:0A", "ip": "198.51.100.22"}
    adapter, fake = _openwrt(**_hosts(TV, other))
    rows = {r["hostname"]: r["id"] for r in _dhcp_rows(await adapter.get_dhcp_static_mappings())}
    result = await adapter.update_dhcp_static_mapping(rows["n9-pc"], {"ip": "198.51.100.21"})
    _refused(result, fake, "198.51.100.21 is already reserved for n9-tv")
    result = await adapter.update_dhcp_static_mapping(rows["n9-pc"], {"mac": MAC})
    _refused(result, fake, "already has 198.51.100.21 reserved in the same network")


def _dhcp_rows(result: AdapterResult) -> list[dict[str, Any]]:
    return _ok(result)["static_mappings"]


async def test_the_right_reservations_are_still_written() -> None:
    """E1605: one device in two networks, an entry that is off, and an edit of the name of
    an entry that was wrong before are no faults. A MAC with dashes is written as dnsmasq
    reads it: it took it for a second name and did not start."""
    adapter, fake = _openwrt(
        **_hosts(
            TV,
            {"name": "n9-off", "mac": "02:00:5E:00:53:0B", "ip": "198.51.100.23", "enable": "0"},
            {"name": "n9-old", "mac": "02:00:5E:00:53:0C", "ip": "203.0.113.9"},
        )
    )
    _ok(await adapter.create_dhcp_static_mapping({"mac": MAC, "ip": "192.0.2.21"}))
    _ok(
        await adapter.create_dhcp_static_mapping(
            {"mac": "02-00-5e-00-53-0d", "ip": "198.51.100.23", "hostname": "n9-new"}
        )
    )
    assert fake.packages["dhcp"][-1]["mac"].lower() == "02:00:5e:00:53:0d"
    rows = {r["hostname"]: r["id"] for r in _dhcp_rows(await adapter.get_dhcp_static_mappings())}
    _ok(await adapter.update_dhcp_static_mapping(rows["n9-old"], {"hostname": "n9-older"}))
    assert fake.packages["dhcp"][2]["name"] == "n9-older"


async def test_one_wireguard_peer_key_is_on_an_interface_once() -> None:
    """E1605: WireGuard knows a peer by its key: the second took the first one's networks."""
    network = [
        *_packages()["network"],
        {".type": "interface", ".name": "wg1", "proto": "wireguard", "listen_port": "51821"},
        {".type": "wireguard_wg0", "public_key": KEY_B, "description": "n9-b"},
    ]
    adapter, fake = _openwrt(network=network)
    peer = {"public_key": KEY_A, "allowed_ips": ["192.0.2.11/32"], "description": "n9-again"}
    result = await adapter.create_wireguard_peer({**peer, "interface": "wg0"})
    _refused(result, fake, "wg0 already has a peer with this public key (n9)")
    assert result.error_code == "CONFLICT"

    rows = {p["name"]: p["id"] for p in _ok(await adapter.get_wireguard_peers())["peers"]}
    result = await adapter.update_wireguard_peer(rows["n9-b"], {"public_key": KEY_A})
    _refused(result, fake, "wg0 already has a peer with this public key (n9)")

    _ok(await adapter.create_wireguard_peer({**peer, "interface": "wg1"}))
    assert fake.packages["network"][-1][".type"] == "wireguard_wg1"


# ---- E1608: undoing a DHCP range changed by hand ---------------------------------

ASKED = {"range": "198.51.100.100-198.51.100.149", "subnet": "198.51.100.0/24"}


async def test_the_undo_leaves_a_dhcp_range_changed_by_hand() -> None:
    """E1608: the undo removed whatever range the interface had by then, and said nothing."""
    scope = _dhcp("dhcp_vlan40", "vlan40", start="50", limit="20")
    adapter, fake = _openwrt(network=[_iface("vlan40", "br-lan.40")], dhcp=[scope])
    result = await adapter.delete_dhcp_scope("vlan40", **ASKED)
    _refused(
        result, fake, "hands out 198.51.100.50-198.51.100.69, not 198.51.100.100-198.51.100.149"
    )
    assert result.error_code == "CONFLICT"
    assert fake.packages["dhcp"] == [scope]

    fake.packages["dhcp"][0].update(start="100", limit="50")
    _ok(await adapter.delete_dhcp_scope("vlan40", **ASKED))
    assert fake.packages["dhcp"] == []


async def test_the_undo_takes_a_range_an_older_version_set() -> None:
    """Up to 27.01.0-beta.7 a range from .1 was moved to .2 and kept its count (E1495), so it
    ended one address later. Its undo took that for a change by hand and was refused."""
    asked = {"range": "198.51.100.1-198.51.100.50", "subnet": "198.51.100.0/24"}
    for limit in ("50", "49"):
        scope = _dhcp("dhcp_vlan40", "vlan40", start="2", limit=limit)
        adapter, fake = _openwrt(network=[_iface("vlan40", "br-lan.40")], dhcp=[scope])
        _ok(await adapter.delete_dhcp_scope("vlan40", **asked))
        assert fake.packages["dhcp"] == []

    scope = _dhcp("dhcp_vlan40", "vlan40", start="2", limit="48")
    adapter, fake = _openwrt(network=[_iface("vlan40", "br-lan.40")], dhcp=[scope])
    result = await adapter.delete_dhcp_scope("vlan40", **asked)
    _refused(result, fake, "hands out 198.51.100.2-198.51.100.49, not 198.51.100.1")


async def test_the_undo_leaves_a_usual_range_changed_by_hand() -> None:
    """Review of 12-29 (L5): a VLAN without a range gets the router's usual one (start 100,
    limit 150), and the undo compared nothing then. A server that was set to its static
    hosts only was changed by hand as well."""
    usual = {"range": "-", "subnet": "198.51.100.0/24"}
    for change, said in (
        ({"start": "50", "limit": "20"}, "hands out 198.51.100.50-198.51.100.69, not the router"),
        ({"dynamicdhcp": "0"}, "hands out addresses to its static hosts only, not the router"),
    ):
        scope = _dhcp("dhcp_vlan40", "vlan40", **{"start": "100", "limit": "150", **change})
        adapter, fake = _openwrt(network=[_iface("vlan40", "br-lan.40")], dhcp=[scope])
        result = await adapter.delete_dhcp_scope("vlan40", **usual)
        _refused(result, fake, said)
        assert result.error_code == "CONFLICT" and fake.packages["dhcp"] == [scope]

    fake.packages["dhcp"][0] = _dhcp("dhcp_vlan40", "vlan40", start="100", limit="150")
    _ok(await adapter.delete_dhcp_scope("vlan40", **usual))
    assert fake.packages["dhcp"] == []


async def test_the_undo_takes_freesdns_own_section_only() -> None:
    """L5: a section made by hand has the usual range too (it is what LuCI fills in), so its
    range does not tell it from the one that is gone. Its name does."""
    by_hand = _dhcp("vlan40", "vlan40", start="100", limit="150")
    rule = {".type": "rule", ".name": "fsdn_dhcp_vlan40", "src": "vlan40", "target": "ACCEPT"}
    adapter, fake = _openwrt(
        network=[_iface("vlan40", "br-lan.40")], dhcp=[by_hand], firewall=[rule]
    )
    usual = {"range": "-", "subnet": "198.51.100.0/24"}
    left = _ok(await adapter.delete_dhcp_scope("vlan40", **usual))
    assert "(vlan40) was left and still hands out addresses" in left["left_in_place"]
    assert "firewall rule that lets DHCP in stays" in left["left_in_place"]
    assert left["already_absent"] is True and "not_its_own" not in left
    assert fake.packages["dhcp"] == [by_hand] and fake.packages["firewall"] == [rule]
    # An undo that takes the interface too, which that section needs, asks this before its
    # first write: the section was "left", and served nobody any more (review of 12-29).
    said = await adapter.vlan_removal_problem(vlan_id=40)
    assert said and "(vlan40) hands out addresses there" in said
    assert "then retry this removal" in said

    fake.packages["firewall"] = []
    assert _ok(await adapter.delete_dhcp_scope("vlan40", **usual))["not_its_own"] is True
    fake.packages["firewall"] = [rule]

    fake.packages["network"] = []  # nothing is served without the interface
    assert await adapter.vlan_removal_problem(vlan_id=40) is None
    gone = _ok(await adapter.delete_dhcp_scope("vlan40", **usual))
    assert gone["already_absent"] is True and "left_in_place" not in gone
    assert fake.packages["dhcp"] == [by_hand] and fake.packages["firewall"] == []


async def test_the_undo_keeps_the_rule_that_another_section_needs() -> None:
    """Review of 12-29: with FreeSDN's section and one made by hand on the interface, the undo
    took the firewall rule as well, and the other one got no request any more."""
    ours = _dhcp("dhcp_vlan40", "vlan40", start="100", limit="150")
    by_hand = _dhcp("office", "vlan40", start="50", limit="20")
    rule = {".type": "rule", ".name": "fsdn_dhcp_vlan40", "src": "vlan40", "target": "ACCEPT"}
    adapter, fake = _openwrt(
        network=[_iface("vlan40", "br-lan.40")], dhcp=[ours, by_hand], firewall=[rule]
    )
    done = _ok(await adapter.delete_dhcp_scope("vlan40", range="-", subnet="198.51.100.0/24"))
    assert "(office) was left" in done["left_in_place"] and "already_absent" not in done
    assert fake.packages["dhcp"] == [by_hand] and fake.packages["firewall"] == [rule]


async def test_an_interface_with_only_freesdns_dhcp_can_go() -> None:
    off = {**_dhcp("office", "vlan40", start="50", limit="20"), "ignore": "1"}
    ours = _dhcp("dhcp_vlan40", "vlan40", start="100", limit="150")
    adapter, _ = _openwrt(network=[_iface("vlan40", "br-lan.40")], dhcp=[ours, off])
    assert await adapter.vlan_removal_problem(vlan_id=40) is None


# ---- E1609: a refused staged change ----------------------------------------------


def _staged(feature: str, listed: AdapterResult) -> Callable[[], Awaitable[Any]]:
    from app.services.adapter_openwrt_dhcp import GatewayOpenWrtDhcpService
    from app.services.adapter_openwrt_firewall import GatewayOpenWrtFirewallService

    made = GatewayOpenWrtDhcpService if ".dhcp." in feature else GatewayOpenWrtFirewallService
    svc: Any = made(MagicMock())
    router = MagicMock(
        get_firewall_rules=AsyncMock(return_value=listed),
        get_dhcp_static_mappings=AsyncMock(return_value=listed),
    )
    svc._get_adapter = AsyncMock(return_value=router)
    svc._resolve_controller_or_gateway = AsyncMock(return_value=MagicMock())
    change = MagicMock(feature=feature, operation="delete", target_id="n9-gone", payload={})
    return lambda: svc.build_applier(change)(change)


@pytest.mark.parametrize(
    ("feature", "row"),
    [
        ("openwrt.firewall.rule", "firewall rule"),
        ("openwrt.dhcp.static_host", "DHCP reservation"),
    ],
)
async def test_a_refused_staged_change_says_it_in_words(feature: str, row: str) -> None:
    """E1609: it showed ``target_id='...' not found on this controller for feature='...'``."""
    from fastapi import HTTPException

    empty = AdapterResult.ok(data={"rules": [], "static_mappings": []})
    with pytest.raises(HTTPException) as gone:
        await _staged(feature, empty)()
    assert gone.value.status_code == 404
    assert f"This {row} was changed or deleted on the router" in gone.value.detail
    assert "nothing was sent" in gone.value.detail

    with pytest.raises(HTTPException) as unread:
        await _staged(feature, AdapterResult.fail("no answer in time"))()
    assert unread.value.status_code == 502
    assert f"list of {row}s could not be read" in unread.value.detail
    assert "no answer in time" in unread.value.detail
    for refused in (gone, unread):
        assert "target_id" not in refused.value.detail and feature not in refused.value.detail
