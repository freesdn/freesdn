# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""What this node says of itself on the Tailscale page (E1525).

The own node was always shown online. One that waits for an administrator's approval was
asked to log in, which does not help, and one that is starting was an error.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.api.v1.endpoints import vpn as vpn_ep
from app.schemas.vpn import TailscaleSetupStatusResponse
from app.services import vpn_integration
from app.services.vpn_integration import TailscaleService, TailscaleSetupService

SELF = {"ID": "n1", "HostName": "freesdn", "DNSName": "freesdn.", "TailscaleIPs": ["100.64.0.1"]}


async def _setup_status(monkeypatch: pytest.MonkeyPatch, **says: Any) -> dict[str, Any]:
    async def _answers() -> bool:
        return True

    async def _run(*cmd: str, **_kw: Any) -> tuple[int, str, str]:
        return 0, "1.90.0" if cmd[1] == "version" else json.dumps(says), ""

    service = TailscaleSetupService()
    monkeypatch.setattr(vpn_integration, "_tailscaled_answers", _answers)
    monkeypatch.setattr(service, "_run_cmd", _run)
    status = await service.get_setup_status()
    TailscaleSetupStatusResponse.model_validate(status)
    return status


@pytest.mark.parametrize(
    ("backend", "state", "authenticated"),
    [
        ("NeedsMachineAuth", "needs_approval", True),
        ("Starting", "starting", True),
        ("NoState", "starting", False),
        ("NeedsLogin", "needs_login", False),
        ("Stopped", "disconnected", True),
        ("Running", "connected", True),
        ("InUseOtherUser", "error", False),
    ],
)
async def test_the_setup_page_is_told_what_the_daemon_says(
    monkeypatch: pytest.MonkeyPatch, backend: str, state: str, authenticated: bool
) -> None:
    status = await _setup_status(monkeypatch, BackendState=backend, Self=SELF)

    assert (status["state"], status["authenticated"]) == (state, authenticated)
    assert status["connected"] is (state == "connected")


async def test_a_node_that_waits_for_approval_is_told_who_can_help(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    status = await _setup_status(monkeypatch, BackendState="NeedsMachineAuth", Self=SELF)

    assert status["hostname"] == "freesdn" and "approve" in status["message"]


async def test_a_daemon_that_has_no_node_yet_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both fields are null until the node is on a tailnet."""
    status = await _setup_status(
        monkeypatch, BackendState="Starting", Self=None, CurrentTailnet=None
    )

    assert (status["state"], status["hostname"], status["tailnet"]) == ("starting", None, None)


@pytest.mark.parametrize("online", [True, False])
async def test_the_own_node_is_online_when_the_daemon_says_so(
    monkeypatch: pytest.MonkeyPatch, online: bool
) -> None:
    parsed = TailscaleService()._parse_status(
        {"BackendState": "Running" if online else "Stopped", "Self": {**SELF, "Online": online}}
    )
    daemon = SimpleNamespace(get_status=AsyncMock(return_value=parsed))
    monkeypatch.setattr(vpn_ep, "TailscaleService", lambda: daemon)

    reply = await vpn_ep.get_tailscale_status(user=SimpleNamespace())  # type: ignore[arg-type]

    assert (reply.self_node.online, reply.self_node.status) == (
        online,
        "online" if online else "offline",
    )
