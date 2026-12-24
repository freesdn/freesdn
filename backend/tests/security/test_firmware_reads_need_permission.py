# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The firmware reads and checks need ``firmware:read`` (S3).

The firmware catalog's writes need an org or super admin and refuse a scoped API key, and
what starts or schedules an upgrade needs ``firmware:upgrade`` (E660). The ten
reads and checks asked only for a signed-in caller: a guest, a custom role without
``firmware:read`` or an API key scoped away from it listed firmware, upgrade jobs and
schedules, and started an update check that reaches the devices and saves what they
report. They now need ``firmware:read``, which every default role but guest holds.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient

_READS = {
    "list_firmwares",
    "get_summary",
    "list_device_status",
    "get_device_status",
    "check_updates",
    "check_compatibility",
    "list_jobs",
    "get_job",
    "list_schedules",
    "get_firmware",
}


def _caller(role: str, permissions: list[str]) -> Any:
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=permissions)


def _read_routes() -> list[Any]:
    from app.api.v1.endpoints import firmware

    routes = [r for r in firmware.router.routes if getattr(r, "name", None) in _READS]
    assert sorted(r.name for r in routes) == sorted(_READS)
    return routes


async def test_a_caller_without_firmware_read_is_refused_by_every_read() -> None:
    from app.api.v1 import deps
    from app.api.v1.endpoints import firmware
    from app.core.dependencies import get_current_active_user

    async def _no_session() -> AsyncIterator[None]:
        yield None

    app = FastAPI()
    app.include_router(firmware.router, prefix="/firmware")
    guest = _caller("guest", ["devices:read", "sites:read"])
    app.dependency_overrides[get_current_active_user] = lambda: guest
    app.dependency_overrides[deps.get_current_active_user] = lambda: guest
    app.dependency_overrides[deps.get_session] = _no_session

    answers = {}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        for route in _read_routes():
            path = "/firmware" + re.sub(r"\{[^}]+\}", str(uuid4()), route.path)
            method = "POST" if "POST" in route.methods else "GET"
            reply = await client.request(method, path, json={} if method == "POST" else None)
            answers[route.name] = reply.status_code
    assert answers == dict.fromkeys(_READS, 403)


@pytest.mark.parametrize("role", ["viewer", "operator", "site_admin", "org_admin"])
async def test_every_default_role_but_guest_passes_the_read_gate(role: str) -> None:
    from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS

    caller = _caller(role, list(DEFAULT_ROLE_PERMISSIONS[role]))
    guest = _caller("guest", list(DEFAULT_ROLE_PERMISSIONS["guest"]))
    for route in _read_routes():
        (gate,) = [d for d in route.dependant.dependencies if d.name == "user"]
        assert await gate.call(current_user=caller) is caller, route.name
        with pytest.raises(HTTPException) as refused:
            await gate.call(current_user=guest)
        assert refused.value.status_code == 403, route.name
