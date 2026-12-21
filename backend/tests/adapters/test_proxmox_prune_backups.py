# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Proxmox backup prune sends its keep options as Proxmox takes them.

Proxmox reads the keep options only inside one ``prune-backups`` property
(``keep-last=1,keep-daily=2``); sent as parameters of their own they are refused with
400 "Parameter verification failed" (lab PVE 9.3.1, 2026-12-08), so every staged prune
FreeSDN sent failed. The fake below refuses them the same way.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.base import AdapterResult
from app.adapters.proxmox.adapter import ProxmoxAdapter, prune_backups_option
from app.adapters.proxmox.client import ProxmoxClient, ProxmoxClientConfig
from app.services.adapter_proxmox_backup import GatewayProxmoxBackupService

PATH = "/nodes/pve1/storage/local/prunebackups"
ROWS = [
    {"volid": "local:backup/vzdump-qemu-201-2026_12_08-10_00_03.vma.zst", "mark": "keep"},
    {"volid": "local:backup/vzdump-qemu-201-2026_12_08-10_00_01.vma.zst", "mark": "remove"},
]


class FakeProxmox:
    """Answers prunebackups as Proxmox does: keep options only inside prune-backups."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path != PATH:
            return httpx.Response(404, json={"data": None})
        loose = sorted(k for k in request.url.params if k.startswith("keep-"))
        if loose:
            return httpx.Response(
                400,
                json={
                    "data": None,
                    "errors": dict.fromkeys(loose, "property is not defined in schema"),
                    "message": "Parameter verification failed.\n",
                },
            )
        if request.method == "GET":
            return httpx.Response(200, json={"data": ROWS})
        return httpx.Response(200, json={"data": None})


@pytest.fixture
def fake() -> FakeProxmox:
    return FakeProxmox()


@pytest.fixture
async def adapter(fake: FakeProxmox) -> Any:
    client = ProxmoxClient(ProxmoxClientConfig(host="192.0.2.1"))
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(fake), base_url="https://pve.invalid"
    )
    client._authenticated = True
    pve = ProxmoxAdapter(host="192.0.2.1", username="root", password="fixture")
    pve._client = client
    pve._connected = True
    try:
        yield pve
    finally:
        await client._http.aclose()


async def test_a_prune_sends_its_keep_options_as_one_property(adapter, fake) -> None:
    with apply_window():
        result = await adapter.prune_backups(
            "pve1", "local", keep_last=1, keep_daily=2, vmid=201, force=True
        )

    assert result.success, result.error
    (request,) = fake.requests
    assert request.method == "DELETE"
    params = dict(request.url.params)
    assert params == {"prune-backups": "keep-last=1,keep-daily=2", "vmid": "201"}


async def test_the_preview_shows_what_those_options_would_delete(adapter, fake) -> None:
    result = await adapter.get_storage_prune_backups("pve1", "local", 201, keep_last=1)

    assert result.success, result.error
    assert result.data == ROWS
    (request,) = fake.requests
    assert request.method == "GET"
    assert dict(request.url.params) == {"prune-backups": "keep-last=1", "vmid": "201"}


async def test_the_preview_without_options_asks_for_the_storage_retention(adapter, fake) -> None:
    result = await adapter.get_storage_prune_backups("pve1", "local")

    assert result.success, result.error
    (request,) = fake.requests
    assert dict(request.url.params) == {}


@pytest.mark.parametrize("value", [0, -1, True, "3", 1.5])
async def test_a_bad_keep_value_is_refused_before_any_call(adapter, fake, value) -> None:
    with apply_window():
        pruned = await adapter.prune_backups("pve1", "local", keep_last=value, force=True)
    previewed = await adapter.get_storage_prune_backups("pve1", "local", keep_last=value)

    for result in (pruned, previewed):
        assert not result.success
        assert result.error == "keep_last must be a whole number of at least 1"
    assert fake.requests == []


def test_the_property_names_every_keep_option_in_proxmox_order() -> None:
    assert (
        prune_backups_option(
            keep_yearly=1,
            keep_monthly=2,
            keep_weekly=3,
            keep_daily=4,
            keep_hourly=5,
            keep_last=6,
        )
        == "keep-last=6,keep-hourly=5,keep-daily=4,keep-weekly=3,keep-monthly=2,keep-yearly=1"
    )
    assert prune_backups_option() is None
    assert prune_backups_option(keep_last=None) is None
    with pytest.raises(ValueError, match="unknown prune option: keep_all"):
        prune_backups_option(keep_all=1)


# ── The staged applier checks the payload before anything is sent ────────────


def _backup_service() -> tuple[GatewayProxmoxBackupService, MagicMock]:
    svc = GatewayProxmoxBackupService(MagicMock())
    pve = MagicMock()
    pve.prune_backups = AsyncMock(return_value=AdapterResult.ok(data=None))
    pve.disconnect = AsyncMock(return_value=None)

    async def _get_proxmox_adapter(*_a: Any, **_kw: Any) -> Any:
        return pve

    svc._get_proxmox_adapter = _get_proxmox_adapter  # type: ignore[method-assign]
    return svc, pve


def _prune(**payload: Any) -> SimpleNamespace:
    return SimpleNamespace(
        feature="proxmox.backup.prune",
        operation="create",
        payload={"node": "pve1", "storage": "local", "confirmed": True, **payload},
        target_id="pve1:local",
        controller_id=uuid4(),
        organization_id=uuid4(),
    )


async def test_the_staged_prune_passes_the_options_on() -> None:
    svc, pve = _backup_service()
    change = _prune(keep_last=1, keep_daily=2, vmid=201)

    await svc.build_applier(change)(change)

    pve.prune_backups.assert_awaited_once_with(
        "pve1", "local", keep_last=1, keep_daily=2, vmid=201, force=True
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"keep_last": 0},
        {"keep_last": "abc"},
        {"keep_daily": True},
        {"keep_weekly": -2},
        {"keep_last": 1, "vmid": "201; x"},
        {"keep_last": 1, "vmid": True},
    ],
)
async def test_a_staged_prune_with_a_bad_value_sends_nothing(payload) -> None:
    svc, pve = _backup_service()
    change = _prune(**payload)

    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)

    assert refused.value.status_code == 400
    pve.prune_backups.assert_not_awaited()
