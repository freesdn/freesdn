# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik security writes through the staged appliers, replayed from the REAL lab CHR.

Each scenario drives the service's ``build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router and reads every step back from the router's own tables, then puts back what
it changed:

``snmp_settings``: the SNMP tab's settings dialog (contact and location set, SNMP left as
it was), then the router's own values put back. ``trap_target``: a trap target added
with the SNMP tab's form (twice: the second changes nothing) and removed. ``radius``: a
disabled RADIUS client for the hotspot service created, changed and deleted (a throwaway
secret, stored REDACTED; API only). ``certificate``: a one-day CA template created and
changed, signed, a leaf signed by it, the leaf revoked, both deleted (API only).
``user``: a router login ``fsdn-cassette-user`` in group ``read``, allowed only from
TEST-NET-1, created, refused a second time under another case (nothing written), changed
(comment, switched off) and deleted in the same run (API only). Project decision 2026-12-08,
lab CHR only: its password is a random one this test makes, never the lab login, never
printed, and REDACTED in the recording.

Importing a certificate needs a file on the router (not recorded).

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario puts back what it changed). Besides FREESDN_RECORD_FIXTURES=1
and FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.services.adapter_mikrotik_security import GatewayMikrotikSecurityService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import register_login_value, use_cassette

TRAP_HOST = "192.0.2.50"  # TEST-NET-1: nothing answers
RADIUS_HOST = "192.0.2.60"
THROWAWAY = "fsdn-cassette-throwaway"  # stored REDACTED
CA = "fsdn-cassette-ca"
LEAF = "fsdn-cassette-leaf"
USER = "fsdn-cassette-user"
NOWHERE = "192.0.2.0/24"  # the only address the throwaway login is allowed from

Apply = Callable[..., Awaitable[Any]]


def throwaway_password() -> str:
    """A fresh random password for a throwaway account (project decision 2026-12-08: never
    the lab login). Scrubbed from the recording wherever it shows, not only under a field
    named password; nothing prints it."""
    value = secrets.token_urlsafe(18)
    register_login_value(value)
    return value


async def snmp_settings_scenario(client: Any, apply: Apply) -> None:
    before = await client.get_snmp_settings()
    enabled = "yes" if before["enabled"] == "true" else "no"
    try:
        # The SNMP tab's settings dialog: SNMP left as it was, a contact and a location.
        await apply(
            "snmp.settings", "update", {"enabled": enabled, "contact": CA, "location": "fsdn lab"}
        )
        after = await client.get_snmp_settings()
        assert (after["enabled"], after["contact"], after["location"]) == (
            before["enabled"],
            CA,
            "fsdn lab",
        )
    finally:
        # The dialog since af2d25e8b: SNMP's state plus the fields changed, an emptied one
        # sent as "" (that clears it on the router).
        await apply(
            "snmp.settings",
            "update",
            {"enabled": enabled, "contact": before["contact"], "location": before["location"]},
        )
    restored = await client.get_snmp_settings()
    assert {k: restored[k] for k in ("enabled", "contact", "location", "trap-target")} == {
        k: before[k] for k in ("enabled", "contact", "location", "trap-target")
    }


async def trap_target_scenario(client: Any, apply: Apply) -> None:
    before = await client.get_snmp_trap_targets()
    assert TRAP_HOST not in before
    await apply("snmp.trap_target", "create", {"host": TRAP_HOST})
    assert await client.get_snmp_trap_targets() == [*before, TRAP_HOST]
    await apply("snmp.trap_target", "create", {"host": TRAP_HOST})
    assert await client.get_snmp_trap_targets() == [*before, TRAP_HOST]
    await apply("snmp.trap_target", "delete", {"host": TRAP_HOST})
    assert await client.get_snmp_trap_targets() == before


async def radius_scenario(client: Any, apply: Apply) -> None:
    def ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r.get("address") == RADIUS_HOST]

    assert not ours(await client.get_radius_servers())
    await apply(
        "radius_server",
        "create",
        {
            "service": "hotspot",
            "address": RADIUS_HOST,
            "secret": THROWAWAY,
            "disabled": "true",
            "comment": CA,
        },
    )
    [row] = ours(await client.get_radius_servers())
    assert (row["service"], row["disabled"], row["comment"]) == ("hotspot", "true", CA)
    await apply("radius_server", "update", {"timeout": "1s"}, target=row[".id"])
    [row] = ours(await client.get_radius_servers())
    assert row["timeout"] in ("1s", "1000ms")
    await apply("radius_server", "delete", target=row[".id"])
    assert not ours(await client.get_radius_servers())


async def certificate_scenario(client: Any, apply: Apply) -> None:
    def named(rows: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
        return [r for r in rows if r.get("name") == name]

    before = {r[".id"] for r in await client.get_certificates()}
    crl_before = await client.get("/certificate/crl")
    assert not named(await client.get_certificates(), CA)
    made: list[str] = []
    try:
        await apply(
            "certificate",
            "create",
            {
                "name": CA,
                "common-name": CA,
                "key-usage": "key-cert-sign,crl-sign",
                "days-valid": "1",
                "key-size": "2048",
            },
        )
        [ca] = named(await client.get_certificates(), CA)
        made.append(ca[".id"])
        await apply("certificate", "update", {"days-valid": "2"}, target=ca[".id"])
        [ca] = named(await client.get_certificates(), CA)
        assert ca["days-valid"] == "2"
        await apply("certificate_sign", "create", {}, target=ca[".id"])
        [ca] = named(await client.get_certificates(), CA)
        assert ca.get("authority") == "true"  # signed as a CA (``private-key`` is redacted)

        await apply(
            "certificate",
            "create",
            {"name": LEAF, "common-name": LEAF, "days-valid": "1", "key-size": "2048"},
        )
        [leaf] = named(await client.get_certificates(), LEAF)
        made.append(leaf[".id"])
        await apply("certificate_sign", "create", {"ca": CA}, target=leaf[".id"])
        [leaf] = named(await client.get_certificates(), LEAF)
        assert (leaf.get("ca"), leaf.get("issued")) == (CA, "true")
        await apply("certificate_revoke", "create", {}, target=leaf[".id"])
        [leaf] = named(await client.get_certificates(), LEAF)
        assert leaf.get("revoked") == "true"
    finally:
        for cid in reversed(made):
            await apply("certificate", "delete", target=cid)
    assert {r[".id"] for r in await client.get_certificates()} == before
    assert await client.get("/certificate/crl") == crl_before


async def user_scenario(client: Any, apply: Apply) -> None:
    def ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if str(r.get("name", "")).lower() == USER]

    assert not ours(await client.get_users())
    try:
        await apply(
            "user",
            "create",
            {
                "name": USER,
                "group": "read",
                "password": throwaway_password(),
                "address": NOWHERE,
                "comment": CA,
            },
        )
        [row] = ours(await client.get_users())
        assert (row["name"], row["group"], row.get("address"), row.get("comment")) == (
            USER,
            "read",
            NOWHERE,
            CA,
        )
        # The duplicate guard: RouterOS names are case-blind, so is the guard; no write.
        with pytest.raises(HTTPException) as refused:
            await apply(
                "user",
                "create",
                {"name": USER.upper(), "group": "read", "password": throwaway_password()},
            )
        assert refused.value.status_code == 409
        assert len(ours(await client.get_users())) == 1
        await apply("user", "update", {"comment": LEAF, "disabled": "true"}, target=row[".id"])
        [row] = ours(await client.get_users())
        assert (row["group"], row.get("comment"), row.get("disabled")) == ("read", LEAF, "true")
    finally:
        for row in ours(await client.get_users()):
            await apply("user", "delete", target=row[".id"])
    assert not ours(await client.get_users())


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("snmp_settings", snmp_settings_scenario),
    ("trap_target", trap_target_scenario),
    ("radius", radius_scenario),
    ("certificate", certificate_scenario),
    ("user", user_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_security_staged_writes_replay(name: str, scenario: Any) -> None:
    require_lab_write_target()
    with use_cassette(f"mikrotik/write_security_{name}_staged", verify_ssl=False):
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
            svc = GatewayMikrotikSecurityService.__new__(GatewayMikrotikSecurityService)
            svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
            svc._get_client = AsyncMock(return_value=client)
            # The guard for FreeSDN's own login reads ``/user`` once more than was
            # recorded; it has its own tests (test_mikrotik_own_access_lockout.py).
            svc._own_login = lambda _client: None

            async def apply(
                feature: str, operation: str, payload: Any = None, target: str | None = None
            ) -> Any:
                change = SimpleNamespace(
                    controller_id=uuid4(),
                    organization_id=uuid4(),
                    feature=f"mikrotik.security.{feature}",
                    operation=operation,
                    payload=payload if payload is not None else {},
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            with apply_window():
                await scenario(client, apply)
