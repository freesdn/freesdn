# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik system writes through the staged appliers, replayed from the REAL lab CHR.

Each scenario drives the service's ``build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router and reads every step back from the router's own tables, then puts back what
it changed:

``service_toggle``: the telnet service switched off and on again by its name (the way the
feature is documented) and by its ``.id``; switching off ``www-ssl``, the service FreeSDN
reaches the router's REST API through, or moving it to another port, refused (nothing
written, the service still on). ``ntp``: the System tab's NTP dialog payload (a primary
and an empty secondary server) set and read back as the router's server list, then the
router's own list put back. ``identity``: the router renamed and renamed back (a name with a
control character refused before the router). ``reboot`` and ``shutdown``: the System
tab's two power actions; RouterOS answers before it goes down, so a recording holds only
the call and that answer. Recorded only with FREESDN_RECORD_POWER=1; the router was seen
going away and coming back (after a shutdown, its VM started again from Proxmox).

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario puts back what it changed). Besides FREESDN_RECORD_FIXTURES=1
and FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host. The replay
client talks HTTPS, as the recording client did, so ``www-ssl`` is FreeSDN's service in
both.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.mikrotik.client import MikroTikAPIError
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

NTP_TEST = "192.0.2.123"  # TEST-NET-1: nothing answers
# Scenarios that take the router down: recorded only on purpose (FREESDN_RECORD_POWER=1).
POWER = frozenset({"reboot", "shutdown"})

Apply = Callable[..., Awaitable[Any]]


async def _refused(apply: Apply, *args: Any, **kwargs: Any) -> int:
    """The applier's refusal, FreeSDN's own (HTTPException) or the router's: its status."""
    with pytest.raises((HTTPException, MikroTikAPIError)) as refused:
        await apply(*args, **kwargs)
    return int(refused.value.status_code or 0)


async def _service(client: Any, name: str) -> dict[str, Any]:
    [row] = [
        r
        for r in await client.get_services()
        if r.get("name") == name and str(r.get("dynamic")) != "true"
    ]
    return row


async def service_toggle_scenario(client: Any, apply: Apply) -> None:
    telnet = await _service(client, "telnet")
    was_off = telnet["disabled"]
    await apply("service_toggle", "update", {"disabled": "true"}, target="telnet")
    assert (await _service(client, "telnet"))["disabled"] == "true"
    await apply("service_toggle", "update", {"disabled": "false"}, target=telnet[".id"])
    assert (await _service(client, "telnet"))["disabled"] == "false"
    if was_off == "true":
        await apply("service_toggle", "update", {"disabled": "true"}, target="telnet")

    www_ssl = await _service(client, "www-ssl")
    for target in ("www-ssl", www_ssl[".id"]):
        assert (
            await _refused(apply, "service_toggle", "update", {"disabled": "yes"}, target=target)
            == 409
        )
    assert (
        await _refused(apply, "service_toggle", "update", {"port": "8443"}, target="www-ssl") == 409
    )
    assert await _service(client, "www-ssl") == www_ssl


async def ntp_scenario(client: Any, apply: Apply) -> None:
    before = client._first(await client.get("/system/ntp/client"))
    # The System tab's dialog: a primary server and an empty secondary.
    await apply("ntp", "update", {"primary-ntp": NTP_TEST, "secondary-ntp": ""})
    after = client._first(await client.get("/system/ntp/client"))
    assert after["servers"] == NTP_TEST
    assert after["enabled"] == before["enabled"]
    await apply("ntp", "update", {"servers": before["servers"]})
    restored = client._first(await client.get("/system/ntp/client"))
    assert (restored["servers"], restored["enabled"]) == (before["servers"], before["enabled"])


async def identity_scenario(client: Any, apply: Apply) -> None:
    name = (await client.get_system_identity())["name"]
    await apply("identity", "update", {"name": "fsdn-cassette-chr"})
    assert (await client.get_system_identity())["name"] == "fsdn-cassette-chr"
    assert await _refused(apply, "identity", "update", {"name": "bad\nname"}) == 400
    await apply("identity", "update", {"name": name})
    assert (await client.get_system_identity())["name"] == name


async def reboot_scenario(client: Any, apply: Apply) -> None:
    """The System tab's Reboot through the staged applier: RouterOS acknowledges, then
    goes down."""
    answer = await apply("reboot", "create", {})
    assert answer == []


async def shutdown_scenario(client: Any, apply: Apply) -> None:
    """The System tab's Shut down: acknowledged the same way; the router then powers off."""
    answer = await apply("shutdown", "create", {})
    assert answer == []


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("service_toggle", service_toggle_scenario),
    ("ntp", ntp_scenario),
    ("identity", identity_scenario),
    ("reboot", reboot_scenario),
    ("shutdown", shutdown_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_system_staged_writes_replay(name: str, scenario: Any) -> None:
    require_lab_write_target()
    if name in POWER and recording_enabled() and os.environ.get("FREESDN_RECORD_POWER") != "1":
        pytest.skip("recording a reboot or shutdown needs FREESDN_RECORD_POWER=1")
    with use_cassette(f"mikrotik/write_system_{name}_staged", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            client = adapter._api
            svc = GatewayMikrotikSystemService.__new__(GatewayMikrotikSystemService)
            svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
            svc._get_client = AsyncMock(return_value=client)

            async def apply(
                feature: str, operation: str, payload: Any = None, target: str | None = None
            ) -> Any:
                change = SimpleNamespace(
                    controller_id=uuid4(),
                    organization_id=uuid4(),
                    feature=f"mikrotik.system.{feature}",
                    operation=operation,
                    payload=payload,
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            with apply_window():
                await scenario(client, apply)
