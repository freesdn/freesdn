# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit of a MikroTik SNMP trap target is refused, not half made (E277).

RouterOS has one comma list of hosts. The staged update was mapped to the add: the new
host was appended, the change was recorded as applied, and the old host went on getting
the traps. The page offers add and delete only; an API caller now hears the same.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_security import GatewayMikrotikSecurityService


async def _apply(client: Any, operation: str) -> None:
    svc = GatewayMikrotikSecurityService.__new__(GatewayMikrotikSecurityService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.security.snmp.trap_target",
        operation=operation,
        payload={"address": "192.0.2.51"},
        target_id="192.0.2.50",
    )
    await svc.build_applier(change)(change)


async def test_an_edit_writes_nothing_and_says_what_to_do() -> None:
    """E277: the old code added the new host beside the old one."""
    client = AsyncMock()
    with pytest.raises(HTTPException) as refused:
        await _apply(client, "update")
    assert refused.value.status_code == 400
    assert "add the new target and delete the old one" in refused.value.detail
    assert client.mock_calls == []


async def test_an_edit_is_refused_when_it_is_staged() -> None:
    """E277: it was staged, and refused only once somebody applied it."""
    svc = GatewayMikrotikSecurityService.__new__(GatewayMikrotikSecurityService)
    resolve = AsyncMock(side_effect=LookupError("staging went on"))
    svc._resolve_controller_or_gateway = resolve  # type: ignore[method-assign]
    ids = {"controller_id": uuid4(), "organization_id": uuid4(), "site_id": None}
    change = {"feature": "mikrotik.security.snmp.trap_target", "payload": {"address": "x"}}
    refused = None
    try:
        await svc.stage_change(**ids, **change, operation="update", target_id="192.0.2.50")
    except HTTPException as exc:
        refused = exc
    except LookupError:
        pass
    assert refused is not None and refused.status_code == 400
    assert "add the new target and delete the old one" in refused.detail
    assert "Nothing was staged" in refused.detail
    with pytest.raises(LookupError):
        await svc.stage_change(**ids, **change, operation="create")


async def test_add_and_delete_still_name_the_host() -> None:
    client = AsyncMock()
    await _apply(client, "create")
    await _apply(client, "delete")
    client.add_snmp_trap_target.assert_awaited_once_with("192.0.2.51", force=True)
    client.remove_snmp_trap_target.assert_awaited_once_with("192.0.2.51", force=True)
