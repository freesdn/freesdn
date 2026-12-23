# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An operation of a module the organization turned off is refused (E415).

Its routes answered 403, while a Fabric call, a connection, an automation or the
assistant still ran the operation. Real PostgreSQL.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio

from app.core.adapter_result import _HTTP_STATUS
from app.core.fabric.execution import OperationContext, OperationResult
from app.core.fabric.executor import operation_executor
from app.core.fabric.operations import Operation, OperationTier
from app.models.core import Organization
from app.modules.models import OrganizationModule


@pytest_asyncio.fixture
async def org(db_session) -> UUID:
    row = Organization(name="fabric", slug=uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row.id


async def _run(db_session, org: UUID, provider: str) -> tuple[OperationResult, list[str]]:
    ran: list[str] = []

    async def _handler(_ctx: Any) -> OperationResult:
        ran.append(provider)
        return OperationResult.ok(output={})

    operation = Operation(
        id=f"{provider or 'test'}.probe",
        title="Probe",
        permission="test.perm",
        handler=_handler,
        tier=OperationTier.NATIVE,
        provider_id=provider,
    )
    context = OperationContext(organization_id=org, params={}, db=db_session)
    return await operation_executor.execute(operation, context), ran


async def test_an_operation_of_a_disabled_module_is_refused(db_session, org) -> None:
    db_session.add(OrganizationModule(organization_id=org, module_id="voip", is_enabled=False))
    await db_session.flush()
    result, ran = await _run(db_session, org, "voip")
    assert (result.success, result.error_code) == (False, "MODULE_DISABLED")
    assert ran == []
    assert _HTTP_STATUS["MODULE_DISABLED"] == 403
    # Another module, and the Fabric's own operations, go on.
    for provider in ("cameras", "fabric"):
        assert (await _run(db_session, org, provider))[1] == [provider]


@pytest.mark.parametrize("enabled", [True, None])
async def test_only_an_explicit_off_counts(db_session, org, enabled) -> None:
    if enabled:
        db_session.add(OrganizationModule(organization_id=org, module_id="voip", is_enabled=True))
        await db_session.flush()
    result, ran = await _run(db_session, org, "voip")
    assert result.success
    assert ran == ["voip"]
