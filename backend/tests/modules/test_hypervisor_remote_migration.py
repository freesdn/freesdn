# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A remote migration sends Proxmox an endpoint it can parse.

``pvesh usage /nodes/<n>/qemu/<id>/remote_migrate`` on the lab cluster (VE 9.3):
``--target-endpoint apitoken=<PVEAPIToken=user@realm!token=SECRET>,host=<ADDRESS>
[,fingerprint=<FINGERPRINT>][,port=<PORT>]`` and a required ``--target-bridge``.
FreeSDN sent ``apitoken=<user>:<secret>@<host>:<port>`` with the bridge optional,
so no remote migration could start; the staged path also deleted the source by
default, unlike the direct route and Proxmox. Nothing is contacted here.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.modules.hypervisor.service import _remote_endpoint
from app.services.adapter_proxmox_container import GatewayProxmoxContainerService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService

FINGERPRINT = ":".join(["AB"] * 32)


def _request(**changes: Any) -> SimpleNamespace:
    fields = {
        "target_host": "pve-b.example.net",
        "target_port": 8006,
        "target_user": "root@pam!migrate",
        "target_token": "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7",
        "target_fingerprint": None,
        "target_bridge": "vmbr0",
    }
    fields.update(changes)
    return SimpleNamespace(**fields)


def test_the_endpoint_is_proxmoxs_property_string() -> None:
    assert _remote_endpoint(_request()) == (
        "apitoken=PVEAPIToken=root@pam!migrate=0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7,"
        "host=pve-b.example.net,port=8006"
    )
    with_fp = _remote_endpoint(_request(target_fingerprint=FINGERPRINT, target_port=8443))
    assert with_fp.endswith(f",host=pve-b.example.net,port=8443,fingerprint={FINGERPRINT}")


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        # a user without a token name: a remote migration logs in with a token only
        ({"target_user": "root@pam"}, "API token id"),
        ({"target_user": "root@pam!x,host=elsewhere"}, "API token id"),
        ({"target_token": "secret,host=elsewhere"}, "secret"),
        ({"target_token": "a=b"}, "secret"),
        ({"target_fingerprint": "AB:CD,host=elsewhere"}, "fingerprint"),
        ({"target_bridge": None}, "target_bridge is required"),
        ({"target_bridge": "  "}, "target_bridge is required"),
    ],
)
def test_a_value_proxmox_would_misread_is_refused(changes: dict, says: str) -> None:
    with pytest.raises(HTTPException) as refused:
        _remote_endpoint(_request(**changes))
    assert refused.value.status_code == 400
    assert says in str(refused.value.detail)


def _staged(kind: str) -> tuple[Any, MagicMock, str]:
    if kind == "vm":
        svc: Any = GatewayProxmoxVmService(MagicMock())
        method = "remote_migrate_vm"
    else:
        svc = GatewayProxmoxContainerService(MagicMock())
        method = "remote_migrate_container"
    adapter = MagicMock()
    setattr(adapter, method, AsyncMock(return_value=AdapterResult.ok(data={"upid": "T"})))
    adapter.disconnect = AsyncMock(return_value=None)

    async def _get_controller(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_proxmox_adapter(*_a: Any, **_kw: Any) -> Any:
        return adapter

    svc._get_controller = _get_controller
    svc._get_proxmox_adapter = _get_proxmox_adapter
    return svc, adapter, method


def _change(kind: str, payload: dict) -> SimpleNamespace:
    return SimpleNamespace(
        feature=f"proxmox.{kind}.remote_migrate",
        operation="create",
        # A remote migration is catastrophic: the staged path needs confirmed.
        payload={"node": "pve1", "confirmed": True, **payload},
        target_id="101",
        controller_id=uuid4(),
        organization_id=uuid4(),
    )


ENDPOINT = "apitoken=PVEAPIToken=root@pam!m=s,host=pve-b.example.net"


@pytest.mark.parametrize("kind", ["vm", "container"])
async def test_the_staged_path_keeps_the_source_unless_asked(kind: str) -> None:
    svc, adapter, method = _staged(kind)
    change = _change(
        kind,
        {"target_endpoint": ENDPOINT, "target_storage": "local-lvm", "target_bridge": "1"},
    )
    await svc.build_applier(change)(change)
    kwargs = getattr(adapter, method).await_args.kwargs
    assert kwargs["delete_source"] is False
    assert kwargs["target_bridge"] == "1"


@pytest.mark.parametrize("kind", ["vm", "container"])
async def test_the_staged_path_requires_a_bridge(kind: str) -> None:
    svc, adapter, method = _staged(kind)
    change = _change(kind, {"target_endpoint": ENDPOINT, "target_storage": "local-lvm"})
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400
    assert "target_bridge" in str(refused.value.detail)
    getattr(adapter, method).assert_not_awaited()
