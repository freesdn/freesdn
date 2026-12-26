# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the guest routes of the hypervisor module answer (E1391, E1397)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.modules.hypervisor import api
from app.modules.hypervisor.service import HypervisorService


class _Adapter:
    def __init__(self) -> None:
        self.get_vm_pending_config = AsyncMock()
        self.get_container_pending_config = AsyncMock()
        self.get_console_proxy = AsyncMock()

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None


@pytest.fixture
def adapter(monkeypatch: pytest.MonkeyPatch) -> Any:
    double = _Adapter()
    monkeypatch.setattr(api, "_get_controller", AsyncMock(return_value=SimpleNamespace(id=uuid4())))
    monkeypatch.setattr(HypervisorService, "_get_adapter", AsyncMock(return_value=double))
    return double


@pytest.mark.parametrize("kind", ["vm", "container"])
async def test_pending_settings_hide_what_the_configuration_hides(adapter: Any, kind: str) -> None:
    """E1391: a guest's configuration does not show its cloud-init address or a password, the
    changes that wait for its next start did."""
    rows = [
        {"key": key, "value": "old", "pending": "new"}
        for key in ("cores", "ipconfig0", "ipconfig1", "cipassword", "sshkeys", "password")
    ]
    read = f"get_{kind}_pending_config"
    getattr(adapter, read).return_value = AdapterResult.ok(rows)
    shown = await getattr(api, read)(uuid4(), "pve1", 101, session=None, current_user=None)
    assert [row["key"] for row in shown] == ["cores"]


async def test_a_spice_console_is_refused_with_a_reason(adapter: Any) -> None:
    """E1397: it answered 200 with an empty ticket, and the page had nothing to open."""
    with pytest.raises(HTTPException) as refused:
        await api.get_console_proxy(
            uuid4(), "pve1", "qemu", 101, console_type="spice", session=None, current_user=None
        )
    assert refused.value.status_code == 400 and "VNC console" in str(refused.value.detail)
    adapter.get_console_proxy.assert_not_awaited()


async def test_a_vnc_console_gives_its_ticket(adapter: Any) -> None:
    adapter.get_console_proxy.return_value = AdapterResult.ok({"ticket": "t", "port": 5900})
    reply = await api.get_console_proxy(
        uuid4(), "pve1", "qemu", 101, console_type="vnc", session=None, current_user=None
    )
    assert reply.ticket == "t"
