# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A number that a JSONB column gives back in another form is signed in that form (E1215).

Such a row, a temperature threshold of ``-0.0`` or a device's counter of ``1e+16``, did not
verify when it was read back. Each audit write checks the newest row first, so every one
after it was refused, and so was the retention.
"""

from __future__ import annotations

import os
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.models.security_audit import AuditLogRecord
from app.services import audit
from app.services.audit import AuditService, _compute_row_hmac

from .test_audit_writer_persistence import cleanup, seed

ORDINARY = [0, 1.0, 0.1, -2.5, 1e-7, 5e-324, 123456789.25, 9007199254740993, 10**20, True, None]


async def _log(engine, org, **fields):
    async with AsyncSession(engine) as session:
        entry = await AuditService(session).log(
            action="update", resource_type="camera", organization_id=org, strict=True, **fields
        )
        await session.commit()
        return entry.id


async def _verdict(engine, *row_ids) -> tuple[list[bool], bool]:
    async with AsyncSession(engine) as reader:
        rows = [await reader.get(AuditLogRecord, row_id) for row_id in row_ids]
        signed = [r.row_hmac == _compute_row_hmac(r.prev_hash, r) for r in rows]
        chain = await AuditService(reader).validate_audit_chain()
    return signed, chain["valid"] and chain["checked"] == len(rows)


@pytest.mark.parametrize(
    ("value", "stored"),
    [
        (-0.0, 0.0),
        (1e16, 10**16),
        (-1.5e16, -15 * 10**15),
        (1e23, 10**23),  # int(1e23) is 99999999999999991611392
        (1.2345678901234567e19, 12345678901234567 * 10**3),
    ],
)
@pytest.mark.parametrize("column", ["changes", "previous_state", "new_state", "extra_metadata"])
async def test_the_next_record_is_written(value, stored, column) -> None:
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    org = uuid4()
    try:
        await seed(engine, org)
        first = await _log(engine, org, **{column: {"at": value, "in": [{"x": (value, "a")}]}})
        second = await _log(engine, org)
        assert await _verdict(engine, first, second) == ([True, True], True)
        async with AsyncSession(engine) as reader:
            kept = getattr(await reader.get(AuditLogRecord, first), column)
        assert kept == {"at": stored, "in": [{"x": [stored, "a"]}]}
        assert type(kept["at"]) is type(stored)
    finally:
        await cleanup(engine, org)


async def test_rows_signed_before_still_verify(monkeypatch) -> None:
    """What was signed without the change verifies with it, and the chain goes on."""
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    org = uuid4()
    try:
        await seed(engine, org)
        with monkeypatch.context() as before:
            before.setattr(audit, "_as_stored", lambda value: value, raising=False)
            old = await _log(engine, org, changes={"n": ORDINARY}, tags=["a"])
        new = await _log(engine, org, changes={"n": ORDINARY}, tags=["a"])
        assert await _verdict(engine, old, new) == ([True, True], True)
    finally:
        await cleanup(engine, org)
