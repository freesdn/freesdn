# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A UniFi write route logs in when its write's turn begins, not when it loads the controller.

The controller pages' write routes (hotspot, captive portal, vouchers, 802.1X, RADIUS,
radio settings, batch reboot and firmware upgrade, backup) took the console's shared
session, logging in when none was pooled, as they loaded the controller: before the
write's exclusive turn, so a cold login reached a console busy with another write, and
a write then refused (read-only mode, staged for approval) had logged in for nothing
(tracked Medium, UniFi piece). The session is now taken when ``within`` enters it,
inside the turn.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import controllers, unifi_deps
from app.services.device_writes import within


class _Session:
    def __init__(self) -> None:
        self.calls: list[Any] = []

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def update_hotspot_config(self, config: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(config)
        return {"success": True}


async def test_a_write_takes_its_session_only_when_its_turn_begins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = _Session()
    taken: list[Any] = []

    async def shared(controller: Any) -> _Session:
        taken.append(controller)
        return session

    monkeypatch.setattr(unifi_deps, "shared_unifi_adapter", shared)
    controller = SimpleNamespace(id="ctrl-1", type="unifi")
    adapter = controllers._UniFiSessionAtTurn(controller)  # type: ignore[arg-type]

    assert taken == []  # loading the controller logged nothing in
    assert not hasattr(adapter, "set_active_site")

    result = await within(adapter, lambda: adapter.update_hotspot_config({"enabled": True}))

    assert taken == [controller]
    assert session.calls == [{"enabled": True}]
    assert result == {"success": True}


def test_a_unifi_write_is_still_refused_802_1x() -> None:
    controller = SimpleNamespace(id="ctrl-1", type="unifi")
    adapter = controllers._UniFiSessionAtTurn(controller)  # type: ignore[arg-type]

    with pytest.raises(HTTPException) as refused:
        controllers._require_dot1x(controller, adapter)  # type: ignore[arg-type]

    assert refused.value.status_code == 501


def test_every_write_route_takes_its_unifi_session_at_its_turn() -> None:
    tree = ast.parse(Path(controllers.__file__).read_text(encoding="utf-8"))
    checked: list[str] = []
    missing: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        methods = {
            d.func.attr
            for d in node.decorator_list
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
        }
        if not methods & {"put", "post", "patch", "delete"}:
            continue
        calls = [
            c for c in ast.walk(node) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
        ]
        loads = [c for c in calls if c.func.id == "_get_controller_and_adapter"]  # type: ignore[attr-defined]
        if not loads or not any(c.func.id == "within" for c in calls):  # type: ignore[attr-defined]
            continue
        checked.append(node.name)
        for load in loads:
            if not any(
                k.arg == "at_write_turn" and isinstance(k.value, ast.Constant) and k.value.value
                for k in load.keywords
            ):
                missing.append(node.name)
    assert len(checked) >= 10
    assert missing == []


async def test_a_login_that_timed_out_at_the_turn_leaves_nothing_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-17 evening logic review (Medium): a login that timed out when the write's turn
    began made the change one whose outcome was left unknown, before any write."""
    import httpx

    from app.adapters.apply_context import counting_device_writes
    from app.adapters.exceptions import AdapterConnectionError
    from app.services.adapter_staging import outcome_is_unknown

    async def shared(controller: Any) -> _Session:
        try:
            raise httpx.ReadTimeout("login")
        except httpx.ReadTimeout as exc:
            raise AdapterConnectionError("login timed out", adapter_id="unifi") from exc

    monkeypatch.setattr(unifi_deps, "shared_unifi_adapter", shared)
    controller = SimpleNamespace(id="ctrl-1", type="unifi")
    adapter = controllers._UniFiSessionAtTurn(controller)  # type: ignore[arg-type]

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterConnectionError) as raised:
            await within(adapter, lambda: adapter.update_hotspot_config({"enabled": True}))

    assert not ledger.took_any()
    assert not outcome_is_unknown(raised.value)
