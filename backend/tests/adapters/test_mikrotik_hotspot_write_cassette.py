# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik hotspot writes through the staged appliers, replayed from the REAL lab CHR.

Each scenario drives the service's ``build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router and reads every step back from the router's own tables, then puts back what
it changed:

``user_profile``: a user profile created and edited with the Hotspot tab's form (rate
limit, timeouts, shared users) and deleted. ``profile``: a hotspot (login) profile
created, changed and deleted (API only). ``server``: a hotspot server created with the
tab's form on the lab LAN port (RouterOS creates it switched off), renamed with the whole
form, switched on (nothing sits behind that port) and off, and deleted; a comment
refused by the router (staging refuses one now); a server switched on on the port FreeSDN
reaches the router through, or the running one moved there, refused (nothing written).
``walled_garden``: an entry added and removed (API only). The router's file list is the
same at the end (anything a server left there is removed).

``user``: a hotspot user ``fsdn-cassette-user`` on the default profile with an uptime
limit, created, changed (limit, comment, switched off) and deleted in the same run (API
only). Project decision 2026-12-08, lab CHR only: its password is a random one this test
makes, never the lab login, never printed, and REDACTED in the recording.

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario puts back what it changed). Besides FREESDN_RECORD_FIXTURES=1
and FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.mikrotik.client import MikroTikAPIError
from app.services.adapter_mikrotik_hotspot import GatewayMikrotikHotspotService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.adapters.test_mikrotik_security_write_cassette import USER, throwaway_password
from tests.fixtures_harness import use_cassette

WAN = "ether1"  # FreeSDN reaches the lab CHR through this port
LAN = "ether2"  # the lab LAN port: nothing behind it
NAME = "fsdn-cassette-hs"
RENAMED = "fsdn-cassette-hs2"
GARDEN_HOST = "fsdn-cassette.invalid"

Apply = Callable[..., Awaitable[Any]]


async def _refused(apply: Apply, *args: Any, **kwargs: Any) -> int:
    """The applier's refusal, FreeSDN's own (HTTPException) or the router's: its status."""
    with pytest.raises((HTTPException, MikroTikAPIError)) as refused:
        await apply(*args, **kwargs)
    return int(refused.value.status_code or 0)


def _named(rows: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return [r for r in rows if r.get("name") == name]


async def user_profile_scenario(client: Any, apply: Apply) -> None:
    assert not _named(await client.get_hotspot_user_profiles(), NAME)
    # The Hotspot tab's user-profile form.
    await apply(
        "user_profile", "create", {"name": NAME, "rate-limit": "1M/2M", "shared-users": "2"}
    )
    [row] = _named(await client.get_hotspot_user_profiles(), NAME)
    assert (row["rate-limit"], row["shared-users"]) == ("1M/2M", "2")
    form = {
        "name": NAME,
        "rate-limit": "2M/4M",
        "session-timeout": "1h",
        "idle-timeout": "10m",
        "shared-users": "3",
    }
    await apply("user_profile", "update", form, target=row[".id"])
    [row] = _named(await client.get_hotspot_user_profiles(), NAME)
    assert (row["rate-limit"], row["session-timeout"], row["idle-timeout"]) == (
        "2M/4M",
        "1h",
        "10m",
    )
    assert row["shared-users"] == "3"
    await apply("user_profile", "delete", target=row[".id"])
    assert not _named(await client.get_hotspot_user_profiles(), NAME)


async def profile_scenario(client: Any, apply: Apply) -> None:
    assert not _named(await client.get_hotspot_profiles(), NAME)
    await apply("profile", "create", {"name": NAME, "login-by": "http-chap"})
    [row] = _named(await client.get_hotspot_profiles(), NAME)
    assert row["login-by"] == "http-chap"
    await apply("profile", "update", {"login-by": "cookie,http-chap"}, target=row[".id"])
    [row] = _named(await client.get_hotspot_profiles(), NAME)
    assert set(row["login-by"].split(",")) == {"cookie", "http-chap"}
    await apply("profile", "delete", target=row[".id"])
    assert not _named(await client.get_hotspot_profiles(), NAME)


async def server_scenario(client: Any, apply: Apply) -> None:
    files = {f[".id"]: f.get("name") for f in await client.get("/file")}
    assert not _named(await client.get_hotspot_servers(), NAME)
    created: dict[str, Any] = {}
    try:
        # Switched on, on the port FreeSDN reaches the router through: refused.
        on_wan = {"name": NAME, "interface": WAN, "profile": "default", "disabled": "false"}
        assert await _refused(apply, "server", "create", on_wan) == 409
        assert not _named(await client.get_hotspot_servers(), NAME)

        # The Hotspot tab's server form, on the lab LAN port: RouterOS creates it off.
        await apply("server", "create", {"name": NAME, "interface": LAN, "profile": "default"})
        [created] = _named(await client.get_hotspot_servers(), NAME)
        assert (created["interface"], created["profile"]) == (LAN, "default")
        assert created["disabled"] == "true"
        # RouterOS keeps no comment on a hotspot server (staging refuses one now).
        assert (
            await _refused(apply, "server", "update", {"comment": "x"}, target=created[".id"])
            == 400
        )
        assert _named(await client.get_hotspot_servers(), NAME) == [created]
        # The tab's edit form sends the whole form again: renamed.
        await apply(
            "server",
            "update",
            {"name": RENAMED, "interface": LAN, "profile": "default"},
            target=created[".id"],
        )
        [row] = _named(await client.get_hotspot_servers(), RENAMED)
        assert (row[".id"], row["interface"], row["disabled"]) == (created[".id"], LAN, "true")
        # Switched on where nothing sits behind it.
        await apply("server", "update", {"disabled": "false"}, target=created[".id"])
        [row] = _named(await client.get_hotspot_servers(), RENAMED)
        assert row["disabled"] == "false"
        # Moved, running, onto FreeSDN's port with the edit form: refused.
        moved = {"name": RENAMED, "interface": WAN, "profile": "default"}
        assert await _refused(apply, "server", "update", moved, target=created[".id"]) == 409
        [row] = _named(await client.get_hotspot_servers(), RENAMED)
        assert (row["interface"], row["disabled"]) == (LAN, "false")
        await apply("server", "update", {"disabled": "true"}, target=created[".id"])
        [row] = _named(await client.get_hotspot_servers(), RENAMED)
        assert row["disabled"] == "true"
    finally:
        if created:
            await apply("server", "delete", target=created[".id"])
    assert not _named(await client.get_hotspot_servers(), NAME)
    assert not _named(await client.get_hotspot_servers(), RENAMED)
    for f in await client.get("/file"):
        if f[".id"] not in files:  # anything the server left behind
            await client.delete("/file", f[".id"], force=True)
    assert {f[".id"]: f.get("name") for f in await client.get("/file")} == files


async def walled_garden_scenario(client: Any, apply: Apply) -> None:
    def ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r.get("dst-host") == GARDEN_HOST]

    assert not ours(await client.get_hotspot_walled_garden())
    await apply(
        "walled_garden", "create", {"dst-host": GARDEN_HOST, "action": "allow", "comment": NAME}
    )
    [row] = ours(await client.get_hotspot_walled_garden())
    assert (row["action"], row["comment"]) == ("allow", NAME)
    await apply("walled_garden", "delete", target=row[".id"])
    assert not ours(await client.get_hotspot_walled_garden())


async def user_scenario(client: Any, apply: Apply) -> None:
    assert not _named(await client.get_hotspot_users(), USER)
    try:
        await apply(
            "user",
            "create",
            {
                "name": USER,
                "password": throwaway_password(),
                "profile": "default",
                "limit-uptime": "1h",
                "comment": NAME,
            },
        )
        [row] = _named(await client.get_hotspot_users(), USER)
        # RouterOS lists a hotspot user's password; never compare or print the row whole.
        assert (row["profile"], row["limit-uptime"], row.get("comment")) == ("default", "1h", NAME)
        await apply(
            "user",
            "update",
            {"limit-uptime": "30m", "comment": RENAMED, "disabled": "true"},
            target=row[".id"],
        )
        [row] = _named(await client.get_hotspot_users(), USER)
        assert (row["limit-uptime"], row.get("comment"), row.get("disabled")) == (
            "30m",
            RENAMED,
            "true",
        )
    finally:
        for row in _named(await client.get_hotspot_users(), USER):
            await apply("user", "delete", target=row[".id"])
    assert not _named(await client.get_hotspot_users(), USER)


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("user_profile", user_profile_scenario),
    ("profile", profile_scenario),
    ("server", server_scenario),
    ("walled_garden", walled_garden_scenario),
    ("user", user_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_hotspot_staged_writes_replay(name: str, scenario: Any) -> None:
    require_lab_write_target()
    with use_cassette(f"mikrotik/write_hotspot_{name}_staged", verify_ssl=False):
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
            svc = GatewayMikrotikHotspotService.__new__(GatewayMikrotikHotspotService)
            svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
            svc._get_client = AsyncMock(return_value=client)

            async def wan_address(_client: Any) -> str:
                [row] = [r for r in await client.get_ip_addresses() if r.get("interface") == WAN]
                return str(row["address"]).split("/")[0]

            svc._management_address = wan_address  # type: ignore[method-assign]

            async def apply(
                feature: str, operation: str, payload: Any = None, target: str | None = None
            ) -> Any:
                change = SimpleNamespace(
                    controller_id=uuid4(),
                    organization_id=uuid4(),
                    feature=f"mikrotik.hotspot.{feature}",
                    operation=operation,
                    payload=payload,
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            with apply_window():
                await scenario(client, apply)
