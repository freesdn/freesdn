# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The MikroTik Backup tab's export and upload reach the router, or are refused with why.

Before 27.01 (lab CHR, RouterOS 7.25):

- The tab's export sends ``{comment, encrypted}`` and names no file. RouterOS answered
  with the text and wrote nothing, so the tab said exported and listed nothing. The export
  now goes to a file (the one named, or ``freesdn-export-<UTC time>``), listed with the
  backups. RouterOS has no comment on an export and cannot encrypt one: both are refused
  when staged, with the reason.
- The tab's upload sends ``content``; the applier read only ``contents``, so every upload
  failed when applied. Both are read. A script (``.rsc``) or a package (``.npk``, which
  RouterOS installs at its next reboot) is refused when staged.

Recorded on the lab CHR in ``tests/adapters/test_mikrotik_backup_write_cassette.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService


class Router:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    async def export_config_to_text(self, file: str | None = None, *, force: bool = False) -> str:
        self.calls.append(("export", file))
        return ""

    async def upload_backup_content(self, name: str, contents: str, *, force: bool = False) -> None:
        self.calls.append(("upload", (name, contents)))


def _svc() -> GatewayMikrotikSystemService:
    return GatewayMikrotikSystemService.__new__(GatewayMikrotikSystemService)


async def _apply(router: Router, feature: str, payload: dict[str, Any]) -> None:
    svc = _svc()
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=router)  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature=f"mikrotik.system.backup.{feature}",
        operation="create",
        payload=payload,
        target_id=None,
    )
    await svc.build_applier(change)(change)


def _stage(feature: str, payload: dict[str, Any]) -> None:
    _svc().prepare_staged_change(
        feature=f"mikrotik.system.backup.{feature}",
        operation="create",
        payload=payload,
        target_id=None,
    )


async def test_the_tabs_export_goes_to_a_dated_file() -> None:
    router = Router()
    payload = {"comment": "", "encrypted": False}
    _stage("export_text", payload)
    await _apply(router, "export_text", payload)
    [(kind, file)] = router.calls
    assert kind == "export"
    assert isinstance(file, str) and file.startswith("freesdn-export-")


async def test_an_export_goes_to_the_file_named() -> None:
    router = Router()
    _stage("export_text", {"file": "before-change"})
    await _apply(router, "export_text", {"file": "before-change"})
    assert router.calls == [("export", "before-change")]


@pytest.mark.parametrize(
    ("payload", "why"),
    [
        ({"comment": "", "encrypted": True}, "cannot encrypt"),
        ({"comment": "", "encrypted": "yes"}, "cannot encrypt"),
        ({"comment": "nightly", "encrypted": False}, "no comment"),
        ({"file": "../x"}, "bare filename"),
    ],
    ids=["encrypted", "encrypted-yes", "a-comment", "a-path"],
)
async def test_an_export_that_cannot_be_made_is_refused(payload: dict[str, Any], why: str) -> None:
    with pytest.raises(HTTPException) as staged:
        _stage("export_text", payload)
    assert staged.value.status_code == 400
    assert why in staged.value.detail and "nothing was staged" in staged.value.detail
    router = Router()
    with pytest.raises(HTTPException):
        await _apply(router, "export_text", payload)  # one staged before the upgrade
    assert router.calls == []


@pytest.mark.parametrize("key", ["content", "contents"])
async def test_an_upload_reads_the_tabs_content(key: str) -> None:
    router = Router()
    payload = {"name": "notes.txt", key: "hello"}
    _stage("upload", payload)
    await _apply(router, "upload", payload)
    assert router.calls == [("upload", ("notes.txt", "hello"))]


@pytest.mark.parametrize(
    ("name", "why"),
    [
        ("restore.rsc", "(.rsc)"),
        ("x.auto.rsc", "(.rsc)"),
        ("RESTORE.RSC", "(.rsc)"),
        ("routeros-7.25.npk", "package (.npk)"),
        ("../x.txt", "bare filename"),
    ],
    ids=["script", "auto-script", "script-upper", "package", "a-path"],
)
async def test_a_script_or_package_upload_is_refused(name: str, why: str) -> None:
    payload = {"name": name, "content": "/system identity set name=x"}
    with pytest.raises(HTTPException) as staged:
        _stage("upload", payload)
    assert staged.value.status_code == 400
    assert why in staged.value.detail and "nothing was staged" in staged.value.detail
    router = Router()
    with pytest.raises(HTTPException):
        await _apply(router, "upload", payload)
    assert router.calls == []
