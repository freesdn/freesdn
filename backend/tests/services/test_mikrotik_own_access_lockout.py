# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik write does not take away the address or the login FreeSDN itself uses (E258).

Switching off the interface FreeSDN comes in through was refused; deleting its address on
the IP tab, or its own user on the Users tab, was not. Either one ends FreeSDN's access
with nothing but the router's console or Winbox to undo it. The same guard now covers the
two other rows that can be the way in: a WireGuard interface and a PPPoE client.

A guard finds the row as the router does: by its id in either case, or by its name. One
that found none let the write through, so ``*a`` or the login's name took it past them.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_ip import GatewayMikrotikIPService
from app.services.adapter_mikrotik_ppp import GatewayMikrotikPppService
from app.services.adapter_mikrotik_security import GatewayMikrotikSecurityService
from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService

SERVICES: dict[str, Any] = {
    "ip": GatewayMikrotikIPService,
    "ppp": GatewayMikrotikPppService,
    "security": GatewayMikrotikSecurityService,
    "vpn": GatewayMikrotikVpnService,
}


class Router:
    """FreeSDN logs in as ``freesdn`` at 10.0.0.1, which sits on ``held_on``."""

    username = "freesdn"
    password = "current"

    def __init__(self, held_on: str = "ether1") -> None:
        self.held_on = held_on
        self.sent: list[tuple[str, Any]] = []

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        return [
            {".id": "*1", "address": "10.0.0.1/24", "interface": self.held_on},
            {".id": "*2", "address": "192.0.2.1/24", "interface": "ether2"},
            {".id": "*3", "address": "10.0.0.1/24", "interface": "ether3", "disabled": "true"},
        ]

    async def get_vlan_interfaces(self) -> list[dict[str, Any]]:
        return []

    async def get_users(self) -> list[dict[str, Any]]:
        return [
            {".id": "*A", "name": "FreeSDN", "group": "full", "address": "10.0.0.0/24"},
            {".id": "*B", "name": "admin", "group": "full", "address": ""},
        ]

    async def get_user_groups(self) -> list[dict[str, Any]]:
        return [
            {"name": "read", "policy": "local,read,api,rest-api,!write,!policy"},
            {"name": "ops", "policy": "local,read,write,policy,api,rest-api,!ftp"},
            {"name": "full", "policy": "local,read,write,policy,api,rest-api,ftp"},
        ]

    async def get_active_sessions(self) -> list[dict[str, Any]]:
        return [
            {"name": "freesdn", "via": "rest-api", "address": "10.0.0.9"},
            {"name": "admin", "via": "winbox", "address": "192.0.2.50"},
        ]

    async def get_wireguard_interfaces(self) -> list[dict[str, Any]]:
        return [{".id": "*W", "name": "wg-mgmt"}, {".id": "*X", "name": "wg-other"}]

    async def get_pppoe_clients(self) -> list[dict[str, Any]]:
        return [{".id": "*P", "name": "pppoe-out1"}]

    def __getattr__(self, name: str) -> Any:
        if not name.startswith(("update_", "delete_")):
            raise AttributeError(name)

        async def write(target: str, data: Any = None, *, force: bool = False) -> None:
            self.sent.append((name, target))

        return write


async def _apply(
    router: Router, feature: str, operation: str, target: str, payload: dict[str, Any] | None = None
) -> None:
    cls = SERVICES[feature.split(".")[0]]
    svc = cls.__new__(cls)
    svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
    svc._get_client = AsyncMock(return_value=router)
    if feature != "security.user":
        svc._management_address = AsyncMock(return_value="10.0.0.1")
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature=f"mikrotik.{feature}",
        operation=operation,
        payload=payload or {},
        target_id=target,
    )
    await svc.build_applier(change)(change)


async def _refused(router: Router, *args: Any) -> str:
    with pytest.raises(HTTPException) as refused:
        await _apply(router, *args)
    assert refused.value.status_code == 409
    assert router.sent == [], "something was written before the refusal"
    return str(refused.value.detail)


async def test_the_address_freesdn_uses_is_not_deleted() -> None:
    """E258: the delete went to the router, which dropped FreeSDN's connection."""
    assert "10.0.0.1" in await _refused(Router(), "ip.address", "delete", "*1")


@pytest.mark.parametrize("target", ["*2", "*3"], ids=["another", "switched off"])
async def test_every_other_address_is_deleted_as_before(target: str) -> None:
    """E258: only the row that holds the way in is kept."""
    router = Router()
    await _apply(router, "ip.address", "delete", target)
    assert router.sent == [("delete_ip_address", target)]


async def test_freesdn_s_own_login_is_not_deleted() -> None:
    """E258: RouterOS login names are case-blind, so ``FreeSDN`` is ``freesdn``."""
    assert "login" in await _refused(Router(), "security.user", "delete", "*A")


@pytest.mark.parametrize("target", ["*a", "FreeSDN"], ids=["the id in lower case", "its name"])
async def test_freesdn_s_own_login_is_found_as_the_router_finds_it(target: str) -> None:
    """E258: neither is the id as listed, so the guard found no row and the delete went
    out; RouterOS deletes the login by either."""
    assert "login" in await _refused(Router(), "security.user", "delete", target)
    await _refused(Router(), "security.user", "update", target, {"disabled": "true"})


@pytest.mark.parametrize(
    ("feature", "target", "held_on"),
    [
        ("ip.address", "*9", "ether1"),
        ("security.user", "*9", "ether1"),
        ("vpn.wireguard.interface", "*9", "wg-mgmt"),
        ("ppp.pppoe_client", "*9", "pppoe-out1"),
    ],
)
async def test_a_row_the_router_does_not_list_is_refused(
    feature: str, target: str, held_on: str
) -> None:
    """E258: what the guard cannot find it cannot clear."""
    assert "does not list" in await _refused(Router(held_on), feature, "delete", target)


@pytest.mark.parametrize("target", ["*w", "wg-mgmt"])
async def test_the_tunnel_is_found_as_the_router_finds_it(target: str) -> None:
    """E258: the WireGuard and PPPoE guards take their row the same way."""
    assert "wg-mgmt" in await _refused(
        Router("wg-mgmt"), "vpn.wireguard.interface", "delete", target
    )


async def test_a_session_the_router_does_not_know_the_way_of_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E258: RouterOS 7.13 to 7.15 say ``(unknown)`` of FreeSDN's own session, so FreeSDN
    did not see that the new list still lets it in."""

    async def sessions(_self: Router) -> list[dict[str, Any]]:
        return [
            {"name": "freesdn", "via": "(unknown)", "address": "10.0.0.9"},
            {"name": "freesdn", "via": "api"},
            {"name": "admin", "via": "(unknown)", "address": "192.0.2.50"},
        ]

    monkeypatch.setattr(Router, "get_active_sessions", sessions)
    router = Router()
    await _apply(router, "security.user", "update", "*A", {"address": "10.0.0.9"})
    assert router.sent == [("update_user", "*A")]


@pytest.mark.parametrize("read", ["get_users", "get_ip_addresses"])
async def test_a_list_that_was_not_read_lets_nothing_through(
    read: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E258: an empty answer body reads as ``{}``, which has no rows."""
    router = Router("wg-mgmt")
    monkeypatch.setattr(router, read, AsyncMock(return_value={}))
    if read == "get_users":
        await _refused(router, "security.user", "delete", "*A")
    else:
        await _refused(router, "ip.address", "delete", "*1")
        await _refused(router, "vpn.wireguard.interface", "delete", "*W")


@pytest.mark.parametrize(
    "payload",
    [
        {"address": ""},
        {"address": "0.0.0.0/0"},
        {"address": "10.0.0.0/16,192.0.2.0/24"},
        {"address": "10.0.0.9"},
        {"name": "freesdn"},
    ],
    ids=["anywhere", "any address", "wider", "just FreeSDN", "the same name in lower case"],
)
async def test_an_edit_that_leaves_freesdn_its_way_in_is_made(payload: dict[str, Any]) -> None:
    """E258: a wider address, or one that still takes FreeSDN in, was refused as a
    lock-out."""
    router = Router()
    await _apply(router, "security.user", "update", "*A", payload)
    assert router.sent == [("update_user", "*A")]


@pytest.mark.parametrize(
    ("after", "passes"),
    [
        ("10.1.0.0/16,2001:db8::/32", True),
        ("2001:db8::/32,10.1.0.0/16", True),
        ("10.1.0.0/16", False),
        ("2001:db8::/32", False),
    ],
    ids=["both kept", "in another order", "IPv6 gone", "IPv4 gone"],
)
async def test_ipv4_and_ipv6_networks_are_each_compared_with_their_own(
    after: str, passes: bool
) -> None:
    """E258: a login that may come from networks of both kinds. FreeSDN's own address is
    in neither here, so only a list that keeps both is no lock-out."""

    class Both(Router):
        async def get_users(self) -> list[dict[str, Any]]:
            both = "10.1.2.0/24,2001:db8:1::/48"
            return [{".id": "*A", "name": "freesdn", "group": "full", "address": both}]

    router = Both()
    if passes:
        await _apply(router, "security.user", "update", "*A", {"address": after})
        assert router.sent == [("update_user", "*A")]
    else:
        await _refused(router, "security.user", "update", "*A", {"address": after})


@pytest.mark.parametrize(
    ("before", "after", "passes"),
    [
        ("ops", "full", True),
        ("read", "ops", True),
        ("full", "ops", False),
        ("ops", "read", False),
        ("ops", "unknown", False),
    ],
)
async def test_a_group_that_may_do_as_much_is_no_lock_out(
    before: str, after: str, passes: bool
) -> None:
    """E258: every other group was refused, ``full`` included."""

    class Grouped(Router):
        async def get_users(self) -> list[dict[str, Any]]:
            return [{".id": "*A", "name": "freesdn", "group": before, "address": ""}]

    router = Grouped()
    if passes:
        await _apply(router, "security.user", "update", "*A", {"group": after})
        assert router.sent == [("update_user", "*A")]
    else:
        await _refused(router, "security.user", "update", "*A", {"group": after})


@pytest.mark.parametrize(
    "payload",
    [
        {"disabled": "true"},
        {"disabled": True},
        {"disabled": "yes"},
        {"group": "read"},
        {"address": "192.0.2.0/24"},
        {"name": "somebody"},
        {"password": "another"},
        {"password": ""},
        {"password": None},
    ],
    ids=[
        "disabled",
        "disabled bool",
        "disabled yes",
        "group",
        "address",
        "name",
        "password",
        "password emptied",
        "no password",
    ],
)
async def test_an_edit_that_locks_freesdn_s_login_out_is_refused(payload: dict[str, Any]) -> None:
    """E258: each of these ends the session FreeSDN writes with. E1570: an empty password
    was taken for "not changed", and the router took it for a login without one."""
    await _refused(Router(), "security.user", "update", "*A", payload)


async def test_an_edit_that_keeps_the_login_working_is_made() -> None:
    """E258: the edit form sends the whole row back; unchanged values are no lock-out."""
    router = Router()
    form = {
        "name": "FreeSDN",
        "group": "full",
        "address": "10.0.0.0/24",
        "disabled": "false",
        "comment": "the controller",
        "password": "current",
    }
    await _apply(router, "security.user", "update", "*A", form)
    assert router.sent == [("update_user", "*A")]


async def test_another_login_is_still_the_operator_s_to_change() -> None:
    router = Router()
    await _apply(router, "security.user", "update", "*B", {"disabled": "true"})
    await _apply(router, "security.user", "delete", "*B")
    assert router.sent == [("update_user", "*B"), ("delete_user", "*B")]


@pytest.mark.parametrize(
    ("feature", "target", "held_on"),
    [("vpn.wireguard.interface", "*W", "wg-mgmt"), ("ppp.pppoe_client", "*P", "pppoe-out1")],
)
async def test_the_tunnel_or_uplink_freesdn_comes_through_stays(
    feature: str, target: str, held_on: str
) -> None:
    """E258: FreeSDN behind a WireGuard tunnel or a PPPoE uplink of this router."""
    assert held_on in await _refused(Router(held_on), feature, "delete", target)
    assert held_on in await _refused(
        Router(held_on), feature, "update", target, {"disabled": "true"}
    )


async def test_other_tunnels_and_harmless_edits_go_through() -> None:
    router = Router("wg-mgmt")
    await _apply(router, "vpn.wireguard.interface", "delete", "*X")
    await _apply(router, "vpn.wireguard.interface", "update", "*W", {"comment": "office"})
    assert router.sent == [
        ("delete_wireguard_interface", "*X"),
        ("update_wireguard_interface", "*W"),
    ]
