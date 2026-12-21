# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik backup, export, upload and neighbour-discovery writes, replayed from the REAL
lab CHR.

Each scenario drives the system service's ``build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router and reads every step back from the router's own tables, then puts back what
it changed:

``backup``: the Backup tab's binary backup made with and without a password (a throwaway
one, stored REDACTED), an export to a named file, and a text file uploaded with the tab's
payload; each listed, then deleted (the backups through the tab's delete, the uploaded
file by its id). The router's file list is the same at the end. ``neighbor``: the
Topology tab's discovery settings (protocols and interface list) changed and put back.
``download``: the tab's download of a binary backup (through ``/file/read``) and of an
export (from its file row), each exactly the size the router lists; a missing file is
none. The backup is ENCRYPTED with a fresh random password scrubbed from the recording:
its bytes land in the cassette, and a plain backup's hold the router's keys and secrets.

``restore`` (API only; recorded only with FREESDN_RECORD_POWER=1): a binary backup made
and restored at once, so the router reboots into the configuration it already had; the
recording waits for the new boot (a shorter uptime than before), then deletes the backup
file, and the router's file list is the same at the end.

Not recorded: firmware and package changes, fetch (they reach outside servers), the
switch chip (a CHR has none).

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario puts back what it changed). Besides FREESDN_RECORD_FIXTURES=1
and FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

import asyncio
import os
import re
import secrets
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.apply_context import apply_window
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import recording_enabled, register_login_value, use_cassette

PLAIN = "fsdn-cassette"
RESTORE = "fsdn-cassette-restore"
LOCKED = "fsdn-cassette-locked"
EXPORT = "fsdn-cassette-export"
UPLOAD = "fsdn-cassette.txt"
THROWAWAY = "fsdn-cassette-throwaway"  # stored REDACTED
DOWNLOAD = "fsdn-cassette-download"

Apply = Callable[..., Awaitable[Any]]


async def _files(client: Any) -> dict[str, str]:
    return {f[".id"]: str(f.get("name")) for f in await client.get_files()}


async def backup_scenario(client: Any, apply: Apply) -> None:
    before = await _files(client)
    assert not {PLAIN, LOCKED, EXPORT, UPLOAD} & {n.rsplit(".", 1)[0] for n in before.values()}
    try:
        # The Backup tab: a binary backup without and with a password.
        await apply("backup.create_binary", "create", {"name": PLAIN})
        await apply("backup.create_binary", "create", {"name": LOCKED, "password": THROWAWAY})
        # An export to a named file (the tab's dialog will name it).
        await apply("backup.export_text", "create", {"file": EXPORT})
        listed = {r["name"] for r in await client.list_backups()}
        assert {f"{PLAIN}.backup", f"{LOCKED}.backup", f"{EXPORT}.rsc"} <= listed
        # The tab's upload payload (``content``), a text file.
        await apply("backup.upload", "create", {"name": UPLOAD, "content": "fsdn cassette\n"})
        assert UPLOAD in (await _files(client)).values()
    finally:
        for name in (f"{PLAIN}.backup", f"{LOCKED}.backup", f"{EXPORT}.rsc"):
            await apply("backup.delete", "delete", {"name": name}, target=name)
        for fid, name in (await _files(client)).items():
            if name == UPLOAD:
                await apply("file_delete", "delete", target=fid)
    assert await _files(client) == before


async def neighbor_scenario(client: Any, apply: Apply) -> None:
    before = await client.get_neighbor_discovery_settings()
    keys = ("protocol", "discover-interface-list")
    try:
        # The Topology tab's discovery settings form.
        await apply(
            "neighbor.settings", "update", {"protocol": "lldp", "discover-interface-list": "all"}
        )
        after = await client.get_neighbor_discovery_settings()
        assert (after["protocol"], after["discover-interface-list"]) == ("lldp", "all")
    finally:
        await apply("neighbor.settings", "update", {k: before[k] for k in keys})
    restored = await client.get_neighbor_discovery_settings()
    assert {k: restored[k] for k in keys} == {k: before[k] for k in keys}


def _random_backup_password() -> str:
    """Scrubbed from the recording wherever it shows; never printed."""
    value = secrets.token_urlsafe(18)
    register_login_value(value)
    return value


async def download_scenario(client: Any, apply: Apply) -> None:
    before = await _files(client)
    backup, export = f"{DOWNLOAD}.backup", f"{DOWNLOAD}.rsc"
    assert not {backup, export} & set(before.values())
    try:
        password = _random_backup_password()
        await apply("backup.create_binary", "create", {"name": DOWNLOAD, "password": password})
        await apply("backup.export_text", "create", {"file": DOWNLOAD})
        sizes = {r["name"]: int(r["size"]) for r in await client.list_backups()}
        # RouterOS's REST API carries no contents for a binary file: /file/read.
        locked = await client.download_backup_file(backup)
        assert locked is not None and len(locked) == sizes[backup] > 1024
        text = await client.download_backup_file(export)
        assert text is not None and len(text) == sizes[export]
        assert text.startswith(b"# ") and b"by RouterOS" in text[:200]
        assert await client.download_backup_file(f"{DOWNLOAD}-none.backup") is None
        assert await client.get_backup_metadata(f"{DOWNLOAD}-none.backup") == {}
    finally:
        for name in (backup, export):
            if name in (await _files(client)).values():
                await apply("backup.delete", "delete", {"name": name}, target=name)
    assert await _files(client) == before


def _seconds(uptime: Any) -> int:
    """RouterOS's uptime ("4d16h4m25s") in seconds."""
    units = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(n) * units[u] for n, u in re.findall(r"(\d+)([wdhms])", str(uptime)))


async def restore_scenario(client: Any, apply: Apply) -> None:
    before = await _files(client)
    assert f"{RESTORE}.backup" not in before.values()
    booted = _seconds((await client.get_system_resource())["uptime"])
    try:
        await apply("backup.create_binary", "create", {"name": RESTORE})
        assert f"{RESTORE}.backup" in {r["name"] for r in await client.list_backups()}
        # RouterOS acknowledges the load, then reboots into the backup.
        assert await apply("backup.restore", "create", {"name": f"{RESTORE}.backup"}) == []
        # Wait for the new boot. A recording sees the router answer (old uptime), stop
        # answering (nothing recorded) and answer again with a shorter uptime; a replay
        # gets the same answers in the same order without waiting.
        for _ in range(150):
            try:
                uptime = _seconds((await client.get_system_resource())["uptime"])
            except Exception:
                if not recording_enabled():
                    raise
                uptime = None
            if uptime is not None and uptime < booted:
                break
            if recording_enabled():
                await asyncio.sleep(2)
        else:
            raise AssertionError("the router did not come back from the restore")
    finally:
        # Also after a refused restore: the router keeps no file of this test.
        if f"{RESTORE}.backup" in (await _files(client)).values():
            await apply(
                "backup.delete", "delete", {"name": f"{RESTORE}.backup"}, target=f"{RESTORE}.backup"
            )
    assert await _files(client) == before


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("backup", backup_scenario),
    ("neighbor", neighbor_scenario),
    ("download", download_scenario),
    ("restore", restore_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_backup_staged_writes_replay(name: str, scenario: Any) -> None:
    require_lab_write_target()
    if name == "restore" and recording_enabled() and os.environ.get("FREESDN_RECORD_POWER") != "1":
        pytest.skip("recording a restore (the router reboots) needs FREESDN_RECORD_POWER=1")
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
                    payload=payload if payload is not None else {},
                    target_id=target,
                )
                svc.prepare_staged_change(
                    feature=change.feature,
                    operation=operation,
                    payload=change.payload,
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            with apply_window():
                await scenario(client, apply)
