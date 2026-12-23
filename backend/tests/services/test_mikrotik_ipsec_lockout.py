# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik IPsec policy change never catches FreeSDN's own traffic to the router.

A policy with ``action=discard``, or ``action=encrypt`` at level ``require`` or
``unique`` (the defaults), drops the traffic it matches or holds it until a security
association is up. Before 27.01 a staged policy whose addresses covered the router's
management address and FreeSDN's was applied as given and cut FreeSDN off; only the
router's console could undo it.

Table order does not save FreeSDN: on the lab CHR (RouterOS 7.25.2, 2026-12-08) an
``action=none`` policy above a ``discard`` policy with the same addresses did not keep
FreeSDN's traffic out of it. So a policy that matches FreeSDN's traffic and drops or holds
it is refused wherever it sits, unless it already did so, unchanged; and an
``action=none`` policy for that traffic stays while such a policy is there.

The router here: FreeSDN connects to 192.0.2.1:443 from 198.51.100.7. Its table holds the
default template, a tunnel to 203.0.113.0/24 and a disabled catch-all. Recorded on the lab
CHR in ``tests/adapters/test_mikrotik_vpn_write_cassette.py`` (``ipsec_guard``).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

import app.services.adapter_mikrotik_vpn as vpn
from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService

MGMT = "192.0.2.1"
FREESDN = "198.51.100.7"


class Router:
    host = MGMT
    port = 443
    username = "freesdn"

    def __init__(self, extra: list[dict[str, Any]] | None = None) -> None:
        self.policies: list[dict[str, Any]] = [
            {
                ".id": "*1",
                "src-address": "0.0.0.0/0",
                "dst-address": "0.0.0.0/0",
                "template": "true",
                "default": "true",
            },
            {
                ".id": "*2",
                "src-address": "192.0.2.0/24",
                "dst-address": "203.0.113.0/24",
                "action": "encrypt",
                "level": "require",
                "tunnel": "true",
                "peer": "branch",
            },
            {
                ".id": "*3",
                "src-address": "0.0.0.0/0",
                "dst-address": "0.0.0.0/0",
                "action": "discard",
                "disabled": "true",
            },
            *(extra or []),
        ]
        self.writes: list[tuple[str, Any]] = []
        self.sessions_read = 0

    async def get_ipsec_policies(self) -> list[dict[str, Any]]:
        return self.policies

    async def get_active_sessions(self) -> list[dict[str, Any]]:
        self.sessions_read += 1
        return [
            {"name": "freesdn", "via": "rest-api", "address": FREESDN},
            {"name": "someone", "via": "winbox", "address": "203.0.113.50"},
        ]

    async def add_ipsec_policy(self, data: dict[str, Any], *, force: bool = False) -> None:
        self.writes.append(("add", data))

    async def update_ipsec_policy(
        self, pid: str, data: dict[str, Any], *, force: bool = False
    ) -> None:
        self.writes.append((pid, data))

    async def delete_ipsec_policy(self, pid: str, *, force: bool = False) -> None:
        self.writes.append(("delete", pid))


BYPASS = {
    ".id": "*4",
    "src-address": "192.0.2.1/32",
    "dst-address": "198.51.100.0/24",
    "action": "none",
}
WIDE = {
    ".id": "*5",
    "src-address": "192.0.2.0/24",
    "dst-address": "0.0.0.0/0",
    "action": "encrypt",
    "peer": "hq",
}
#: A tunnel FreeSDN's traffic already goes through (its SA is up: FreeSDN reaches the router).
CARRIER = {
    ".id": "*6",
    "src-address": "192.0.2.1/32",
    "dst-address": "198.51.100.0/24",
    "action": "encrypt",
    "level": "require",
    "tunnel": "true",
    "peer": "freesdn-site",
}


@pytest.fixture(autouse=True)
def no_local_route(monkeypatch: pytest.MonkeyPatch) -> None:
    """The test host's own route toward 192.0.2.1 is not part of these cases."""
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: None)


async def _apply(
    router: Router, operation: str, payload: Any = None, target: str | None = None
) -> None:
    svc = GatewayMikrotikVpnService.__new__(GatewayMikrotikVpnService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=router)  # type: ignore[method-assign]
    svc._management_address = AsyncMock(return_value=MGMT)  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.vpn.ipsec.policy",
        operation=operation,
        payload=payload,
        target_id=target,
    )
    await svc.build_applier(change)(change)


@pytest.mark.parametrize(
    ("extra", "operation", "payload", "target"),
    [
        ([], "create", {"src-address": "192.0.2.1/32", "dst-address": "0.0.0.0/0"}, None),
        (
            [],
            "create",
            {"src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0", "action": "discard"},
            None,
        ),
        (
            [],
            "create",
            {
                "src-address": "198.51.100.0/24",
                "dst-address": "192.0.2.0/24",
                "level": "unique",
                "protocol": "tcp",
                "dst-port": "443",
            },
            None,
        ),
        ([], "update", {"disabled": "false"}, "*3"),
        ([], "update", {"dst-address": "0.0.0.0/0"}, "*2"),
        ([BYPASS, WIDE], "delete", None, "*4"),
        ([BYPASS, WIDE], "update", {"disabled": "yes"}, "*4"),
        ([BYPASS, WIDE], "update", {"dst-address": "203.0.113.0/24"}, "*4"),
        (
            [BYPASS],
            "create",
            {**{k: v for k, v in WIDE.items() if k != ".id"}, "place-before": "*4"},
            None,
        ),
        ([BYPASS], "create", {k: v for k, v in WIDE.items() if k != ".id"}, None),
        ([CARRIER], "update", {"peer": "elsewhere"}, "*6"),
    ],
    ids=[
        "create-from-the-router-to-anywhere",
        "create-discard-everything",
        "create-from-freesdn-to-the-router-port",
        "switch-on-the-catch-all-discard",
        "widen-a-tunnel-over-freesdn",
        "remove-the-bypass-above-a-wide-policy",
        "switch-off-the-bypass",
        "narrow-the-bypass-off-freesdn",
        "place-a-wide-policy-above-the-bypass",
        "create-a-wide-policy-even-below-a-bypass",
        "move-the-tunnel-freesdn-goes-through-to-another-peer",
    ],
)
async def test_a_policy_that_catches_freesdns_traffic_is_refused(
    extra: list[dict[str, Any]],
    operation: str,
    payload: dict[str, Any] | None,
    target: str | None,
) -> None:
    router = Router(extra)
    with pytest.raises(HTTPException) as refused:
        await _apply(router, operation, payload, target)
    assert refused.value.status_code == 409
    assert "could cut FreeSDN off from the router" in refused.value.detail
    assert f"at {MGMT} from {FREESDN}" in refused.value.detail
    assert router.writes == []


@pytest.mark.parametrize(
    ("extra", "operation", "payload", "target"),
    [
        # Off, a template, or letting traffic through: nothing to judge, nothing read.
        (
            [],
            "create",
            {"src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0", "disabled": "true"},
            None,
        ),
        (
            [],
            "create",
            {
                "src-address": "0.0.0.0/0",
                "dst-address": "0.0.0.0/0",
                "template": "yes",
                "group": "roadwarriors",
            },
            None,
        ),
        (
            [],
            "create",
            {"src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0", "action": "none"},
            None,
        ),
        (
            [],
            "create",
            {"src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0", "level": "use"},
            None,
        ),
        # Enabled, holding traffic, but not FreeSDN's.
        ([], "create", {"src-address": "10.1.0.0/16", "dst-address": "10.2.0.0/16"}, None),
        (
            [],
            "create",
            {
                "src-address": "192.0.2.0/24",
                "dst-address": "203.0.113.0/24",
                "tunnel": "yes",
                "peer": "branch2",
            },
            None,
        ),
        (
            [],
            "create",
            {"src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0", "protocol": "udp"},
            None,
        ),
        (
            [],
            "create",
            {
                "src-address": "192.0.2.1/32",
                "dst-address": "0.0.0.0/0",
                "protocol": "tcp",
                "src-port": "8291",
            },
            None,
        ),
        ([], "create", {"src-address": "::/0", "dst-address": "::/0"}, None),
        # A policy that already matched FreeSDN's traffic, its verdict unchanged.
        ([BYPASS, WIDE], "update", {"comment": "hq tunnel"}, "*5"),
        ([BYPASS, WIDE], "delete", None, "*5"),
        ([CARRIER], "update", {"comment": "FreeSDN's site"}, "*6"),
        # A bypass with nothing that drops or holds FreeSDN's traffic.
        ([BYPASS], "delete", None, "*4"),
        # Changes that leave FreeSDN's traffic alone.
        ([], "update", {"level": "unique", "comment": "branch"}, "*2"),
        ([], "update", {"disabled": "true"}, "*2"),
        ([], "delete", None, "*2"),
    ],
    ids=[
        "create-switched-off",
        "create-a-template",
        "create-a-bypass",
        "create-level-use",
        "create-between-two-other-networks",
        "create-a-second-tunnel",
        "create-for-udp-only",
        "create-for-winbox-port-only",
        "create-ipv6-only",
        "comment-the-wide-policy",
        "remove-the-wide-policy",
        "comment-the-tunnel-freesdn-goes-through",
        "remove-a-bypass-nothing-needs",
        "edit-a-tunnel-that-misses-freesdn",
        "switch-off-a-tunnel",
        "remove-a-tunnel",
    ],
)
async def test_a_policy_that_leaves_freesdns_traffic_alone_is_applied(
    extra: list[dict[str, Any]],
    operation: str,
    payload: dict[str, Any] | None,
    target: str | None,
) -> None:
    router = Router(extra)
    await _apply(router, operation, payload, target)
    assert len(router.writes) == 1


async def test_a_policy_is_found_as_the_router_finds_it() -> None:
    """E258: ``*a`` is the row ``*A`` to RouterOS; the guard found none and let the
    removal of the bypass through."""
    router = Router([{**BYPASS, ".id": "*A"}, WIDE])
    with pytest.raises(HTTPException) as refused:
        await _apply(router, "delete", None, "*a")
    assert refused.value.status_code == 409
    assert router.writes == []


async def test_a_policy_the_router_does_not_list_is_refused() -> None:
    """E258: what the guard cannot find it cannot clear."""
    router = Router()
    with pytest.raises(HTTPException) as refused:
        await _apply(router, "update", {"comment": "x"}, "*99")
    assert refused.value.status_code == 409 and "does not list" in refused.value.detail
    assert router.writes == []


async def test_a_new_policy_that_cannot_hold_traffic_reads_nothing() -> None:
    router = Router()
    router.get_ipsec_policies = AsyncMock(side_effect=AssertionError)  # type: ignore[method-assign]
    await _apply(router, "create", {"src-address": "0.0.0.0/0", "disabled": "true"})
    assert router.sessions_read == 0
    assert router.writes == [("add", {"src-address": "0.0.0.0/0", "disabled": "true"})]


async def test_an_unknown_freesdn_address_counts_as_any() -> None:
    """When neither the route nor the router's sessions tell FreeSDN's address, a policy
    from the router's address to any one address counts as matching FreeSDN's traffic."""
    router = Router()
    router.get_active_sessions = AsyncMock(return_value=[])  # type: ignore[method-assign]
    with pytest.raises(HTTPException) as refused:
        await _apply(
            router, "create", {"src-address": "192.0.2.1/32", "dst-address": "203.0.113.9/32"}
        )
    assert "from an address it could not tell" in refused.value.detail
    assert router.writes == []
    other = {"src-address": "10.1.0.0/16", "dst-address": "10.2.0.0/16"}
    await _apply(router, "create", other)
    assert router.writes == [("add", other)]


async def test_the_hosts_own_route_counts_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """The local source address toward the router joins the router's session addresses."""
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: "100.64.0.9")
    router = Router()
    with pytest.raises(HTTPException) as refused:
        await _apply(
            router, "create", {"src-address": "192.0.2.1/32", "dst-address": "100.64.0.0/10"}
        )
    assert "from 100.64.0.9, 198.51.100.7" in refused.value.detail
