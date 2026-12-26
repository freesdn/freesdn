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
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.models.security_audit import AuditLogRecord
from app.services import audit, audit_chain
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


async def _signed_as_passed(engine, org, monkeypatch, **fields):
    """A row as 27.01.0-beta.4 and earlier signed it."""
    with monkeypatch.context() as before:
        before.setattr(audit, "_as_stored", lambda value: value)
        return await _log(engine, org, **fields)


@pytest.mark.parametrize(
    "body",
    [
        {"at": -0.0},
        {"at": 1e16},
        {"at": -0.0, "really": 0.0, "count": 10**16, "counter": 1e16, "in": [{"x": 1e23}]},
        {"many": [-0.0] * 20},
        {"many": [-0.0] * 20, "count": 10**16},
        {"many": [1e16] * 20, "really": 0.0},
    ],
)
async def test_an_installation_stopped_by_such_a_row_goes_on(monkeypatch, body) -> None:
    """E1267. Old: signed before the upgrade, as the newest row it still failed its check
    after it, and nothing was written any more."""
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    org = uuid4()
    try:
        await seed(engine, org)
        await _signed_as_passed(engine, org, monkeypatch, changes=body)
        await _log(engine, org)
        async with AsyncSession(engine) as reader:
            chain = await AuditService(reader).validate_audit_chain()
        assert chain["valid"] is True and chain["checked"] == 2
    finally:
        await cleanup(engine, org)


@pytest.mark.parametrize(
    ("was", "now"), [(-0.0, "1.0"), (1e16, "10000000000000001"), (1e16, "1.5"), (-0.0, "false")]
)
async def test_an_altered_number_is_still_found(monkeypatch, was, now) -> None:
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    org = uuid4()
    try:
        await seed(engine, org)
        row = await _signed_as_passed(engine, org, monkeypatch, changes={"at": was})
        async with AsyncSession(engine) as writer:
            await writer.execute(
                text(
                    "UPDATE audit.audit_logs SET changes = CAST(:body AS jsonb) WHERE id = :id"
                ),
                {"body": f'{{"at": {now}}}', "id": row},
            )
            await writer.commit()
        with pytest.raises(ValueError):
            await _log(engine, org)
    finally:
        await cleanup(engine, org)


def test_a_row_full_of_such_numbers_is_not_tried_in_every_mix() -> None:
    row = AuditLogRecord(id=uuid4(), changes={"n": [0.0] * 8}, tags=[])
    assert len(list(audit_chain._older_bodies(row))) == 2**8 - 1
    row.changes = {"n": [0.0] * 9}
    [body] = audit_chain._older_bodies(row)
    assert str(body.changes) == str({"n": [-0.0] * 9}) and body.id == row.id
    row.changes = {"n": [0.0] * 9, "at": 10**16}
    assert len(list(audit_chain._older_bodies(row))) == 3
    row.changes = {"n": [1, 1.5, True, None, "0.0"]}
    assert list(audit_chain._older_bodies(row)) == []
