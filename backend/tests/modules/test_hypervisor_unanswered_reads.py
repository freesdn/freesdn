# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A question that Proxmox does not answer is Proxmox's failure, said in words (E1771).

With the lab's nodes switched off, eleven reads answered 400 "ProxmoxApiError": the caller's
fault, and a class name for a reason."""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.modules.hypervisor import api
from app.modules.hypervisor.service import HypervisorService

READS = [
    "get_sdn_zones",
    "get_sdn_vnets",
    "get_sdn_controllers",
    "get_cluster_options",
    "get_cluster_log",
    "get_cluster_config_nodes",
    "get_cluster_replication",
    "get_replication_log",
    "get_node_apt_updates",
    "get_node_apt_versions",
    "get_node_certificates",
    "get_node_subscription",
    "get_vm_pending_config",
    "get_container_pending_config",
]


async def _refused(monkeypatch: pytest.MonkeyPatch, read: str, result: AdapterResult) -> Any:
    monkeypatch.setattr(api, "_get_controller", AsyncMock(return_value=SimpleNamespace(id=uuid4())))
    adapter = AsyncMock()
    adapter.__aenter__.return_value = adapter
    monkeypatch.setattr(HypervisorService, "_get_adapter", AsyncMock(return_value=adapter))
    for name, _method in inspect.getmembers(HypervisorService, inspect.iscoroutinefunction):
        if not name.startswith("_") and f"svc.{name}(" in inspect.getsource(getattr(api, read)):
            monkeypatch.setattr(HypervisorService, name, AsyncMock(return_value=result))
    values = {"vmid": 101, "max_entries": 5}
    given = {
        name: values.get(name, "pve1")
        for name in inspect.signature(getattr(api, read)).parameters
        if name not in ("controller_id", "session", "current_user", "request")
    }
    with pytest.raises(HTTPException) as answer:
        await getattr(api, read)(uuid4(), **given, session=None, current_user=None)
    return answer.value


@pytest.mark.parametrize("read", READS)
async def test_a_silent_host_is_not_the_callers_fault(
    monkeypatch: pytest.MonkeyPatch, read: str
) -> None:
    answer = await _refused(monkeypatch, read, AdapterResult.fail("ProxmoxApiError"))
    assert answer.status_code == 502
    assert answer.detail.startswith("Failed to ")
    assert answer.detail.endswith(": Proxmox did not answer, or refused the question")


async def test_a_reason_in_words_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    words = "The certificate was not accepted"
    for error in (f"ProxmoxApiError: {words}", words):
        answer = await _refused(monkeypatch, "get_cluster_log", AdapterResult.fail(error))
        assert (answer.status_code, answer.detail) == (502, words)
    missing = AdapterResult.fail("ProxmoxApiError", error_code="NOT_FOUND")
    assert (await _refused(monkeypatch, "get_replication_log", missing)).status_code == 404


def test_every_route_answers_a_failed_read_the_same_way() -> None:
    assert "status_code=400, detail=reply_text(result.error) or \"Failed to get" not in (
        inspect.getsource(api)
    )
