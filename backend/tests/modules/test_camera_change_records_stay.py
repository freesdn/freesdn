# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The audit record of a camera change stays when the change is refused (E1208, E1237).

The record was written in the transaction of the request. A refused or failed change and a
PTZ move the camera did not make are answered with an error, and the request's transaction
is rolled back then, so the audit log showed only what had worked. After a change that was
made, the request read the setting back from the camera with the record not saved yet: the
audit log takes one writer at a time, so every other audited action waited for that camera.

The rest of the suite joins such records to the test's own transaction (tests/conftest.py).
Here they get a connection of their own, as in production.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.runtime_flags as rf
import app.services.device_writes as device_writes
from app.core.dependencies import CurrentUser
from app.db.session import create_test_engine
from app.models.core import Organization, Site, User
from app.models.security_audit import AuditLogRecord
from app.modules.cameras import api, config_write
from app.modules.cameras.config_write import staged_camera_write
from app.modules.cameras.service import CameraError


@pytest.fixture
async def desk(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """The request (``desk.request``), and the records on a connection of their own."""
    engine = create_test_engine()
    try:
        async with engine.connect() as connection:
            outer = await connection.begin()

            def own() -> AsyncSession:
                return AsyncSession(
                    bind=connection,
                    expire_on_commit=False,
                    join_transaction_mode="create_savepoint",
                )

            async with own() as setup:
                org = Organization(name="Yard", slug=uuid4().hex)
                setup.add(org)
                await setup.flush()
                site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
                setup.add(site)
                await setup.commit()
            monkeypatch.setattr(device_writes, "ledger_session_factory", lambda _db: own())
            monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
            user = User(
                id=uuid4(), email="a@example.com", organization_id=org.id, role="org_admin"
            )
            # A wait for the audit log's lock is a failure here, not a test without an end.
            await db_session.execute(text("SET LOCAL lock_timeout = '5s'"))
            yield SimpleNamespace(
                request=db_session,
                own=own,
                camera=SimpleNamespace(
                    id=uuid4(), organization_id=org.id, site_id=site.id, name="Gate"
                ),
                user=CurrentUser(user, permissions=[]),
            )
            await outer.rollback()
    finally:
        await engine.dispose()


@pytest.fixture
def straight_through(monkeypatch: pytest.MonkeyPatch) -> None:
    """The change goes straight to the camera. The chokepoint audits it too and saves that
    at once; ``desk`` saves nothing until its end, so its lock on the audit log would stay."""

    async def write(_db: Any, *, perform: Any, **_kwargs: Any) -> Any:
        return await perform()

    monkeypatch.setattr(config_write, "write_through_staging", write)


async def _recorded(desk: Any) -> list[dict[str, Any]]:
    """What the audit log says of the camera once the request has ended badly."""
    await desk.request.rollback()
    async with desk.own() as reader:
        rows = await reader.scalars(
            select(AuditLogRecord).where(AuditLogRecord.resource_id == str(desk.camera.id))
        )
        return [row.extra_metadata for row in rows]


async def _change(desk: Any, answer: Exception | None = None) -> Any:
    async def capture() -> dict[str, Any]:
        return {"enabled": False}

    async def apply() -> dict[str, Any]:
        if answer is not None:
            raise answer
        return {"success": True}

    return await staged_camera_write(
        db=desk.request,
        actor_id=None,
        organization_id=desk.camera.organization_id,
        camera=desk.camera,
        feature="motion_detection",
        capture=capture,
        apply=apply,
    )


async def test_the_record_of_a_change_the_camera_refused_stays(
    desk: Any, straight_through: None
) -> None:
    with pytest.raises(RuntimeError):
        await _change(desk, RuntimeError("the camera refused it"))

    (record,) = await _recorded(desk)
    assert (record["config"], record["outcome"]) == ("motion_detection", "failure")
    assert "the camera refused it" in record["error"]


async def test_the_record_of_a_change_read_only_mode_refused_stays(
    desk: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: True)

    with pytest.raises(HTTPException) as refused:
        await _change(desk)

    assert refused.value.status_code == 403
    (record,) = await _recorded(desk)
    assert record["outcome"] == "failure"


async def test_nobody_waits_for_the_audit_log_while_a_setting_is_read_back(
    desk: Any, straight_through: None
) -> None:
    """E1237: the request held the audit log's lock from the record to its end."""
    await _change(desk)

    # What the route does next is ask the camera for the setting it has now.
    held = await desk.request.scalar(
        text(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
        )
    )
    assert held == 0
    (record,) = await _recorded(desk)
    assert record["outcome"] == "success"


@pytest.mark.parametrize("how", ["refused", "no answer"])
async def test_the_record_of_a_ptz_move_that_failed_stays(
    desk: Any, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The second had no record at all, though the camera may have moved."""

    class _Camera:
        db = desk.request

        async def control_ptz(self, **_move: Any) -> dict[str, Any]:
            if how == "no answer":
                raise CameraError("PTZ command failed")
            return {"action": "left", "success": False}

    async def allowed(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(api, "_enforce_camera_access", allowed)

    with pytest.raises(HTTPException) as failed:
        await api.control_ptz(
            desk.camera.id, desk.user, _Camera(), desk.request, action="left", speed=50
        )

    assert failed.value.status_code == (502 if how == "refused" else 400)
    (record,) = await _recorded(desk)
    assert (record["ptz_action"], record["succeeded"]) == ("left", False)
