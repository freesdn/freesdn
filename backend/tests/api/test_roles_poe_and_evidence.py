# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Two decisions of the owner of 2026-12-25 on what a role may do.

PoE on a port is for administrators, on every route that names it (E658). Guests, who may
look at a camera live, do not read the list of evidence holds.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI

from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    CurrentUser,
    get_current_active_user,
)
from app.db import get_session
from tests.account_helpers import account, organization, signed_in, use_session

PORT = f"{uuid4()}/ports/1"


@pytest.mark.parametrize(
    ("role", "refused"),
    [("guest", True), ("viewer", True), ("operator", True), ("site_admin", False)],
)
@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", f"network/devices/{PORT}/poe", {"enabled": False}),
        ("PATCH", f"network/devices/{PORT}", {"poe_enabled": False}),
        ("POST", f"switches/{PORT}/poe?enabled=false", {"enabled": False}),
        ("PATCH", f"switches/{PORT}", {"poe_config": {"enabled": False}}),
    ],
)
async def test_poe_on_a_port_is_for_administrators(
    db_session, monkeypatch, method: str, path: str, body: Any, role: str, refused: bool
) -> None:
    use_session(db_session, monkeypatch)
    user = await account(db_session, await organization(db_session), role)
    async with signed_in(user) as client:
        answer = await client.request(method, f"/api/v1/{path}", json=body)
    assert answer.status_code == (403 if refused else 404), answer.text


@pytest.mark.parametrize(
    ("role", "status"),
    [("guest", 403), ("viewer", 403), ("operator", 403), ("site_admin", 404), ("org_admin", 404)],
)
@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", f"poe/ports/{uuid4()}", {"poe_enabled": False}),
        ("POST", f"poe/ports/{uuid4()}/reset", {}),
        ("POST", "poe/ports/bulk", {"port_ids": [str(uuid4())], "poe_enabled": False}),
    ],
)
async def test_the_poe_page_asks_for_what_the_switch_page_asks_for(
    db_session, monkeypatch, method: str, path: str, body: Any, role: str, status: int
) -> None:
    """E1632: a site administrator switched PoE on the switch page and saw "view only" here."""
    use_session(db_session, monkeypatch)
    user = await account(db_session, await organization(db_session), role)
    async with signed_in(user) as client:
        answer = await client.request(method, f"/api/v1/{path}", json=body)
    assert answer.status_code == status, answer.text


@pytest.mark.parametrize(("role", "status"), [("site_admin", 403), ("org_admin", 404)])
async def test_a_poe_schedule_stays_with_the_organizations_administrators(
    db_session, monkeypatch, role: str, status: int
) -> None:
    """It may name ports of every site."""
    use_session(db_session, monkeypatch)
    user = await account(db_session, await organization(db_session), role)
    async with signed_in(user) as client:
        answer = await client.delete(f"/api/v1/poe/schedules/{uuid4()}")
    assert answer.status_code == status, answer.text


@pytest.mark.parametrize(
    ("role", "status"), [("guest", 403), ("viewer", 200), ("operator", 200), ("org_admin", 200)]
)
async def test_a_guest_reads_no_evidence_holds(db_session, role: str, status: int) -> None:
    """The list and one hold: a camera, a period and why it was kept."""
    from app.modules.cameras.api import evidence_router

    user = await account(db_session, await organization(db_session), role)
    principal = CurrentUser(user, permissions=DEFAULT_ROLE_PERMISSIONS[role])
    app = FastAPI()
    app.include_router(evidence_router)
    app.dependency_overrides[get_current_active_user] = lambda: principal
    app.dependency_overrides[get_session] = lambda: db_session

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        listed = await client.get("/evidence")
        one = await client.get(f"/evidence/{uuid4()}")
    assert listed.status_code == status, listed.text
    assert one.status_code == (403 if status == 403 else 404), one.text


@pytest.mark.parametrize(
    ("role", "status"),
    [("viewer", 403), ("operator", 403), ("site_admin", 404), ("org_admin", 404)],
)
@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/poe/cycle"), ("POST", "/poe/enable"), ("POST", "/poe/disable"), ("PUT", "")],
)
async def test_poe_through_the_network_module_too(
    db_session, method: str, path: str, role: str, status: int
) -> None:
    """The module has port routes of its own, and one of them cuts the power for real."""
    from app.modules.network.api import router

    user = await account(db_session, await organization(db_session), role)
    principal = CurrentUser(user, permissions=DEFAULT_ROLE_PERMISSIONS[role])
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_current_active_user] = lambda: principal
    app.dependency_overrides[get_session] = lambda: db_session
    target = next(
        r.path for r in router.routes if r.path.endswith("/ports/{port_id}/poe/cycle")
    ).removesuffix("/poe/cycle")
    url = target.format(device_id=uuid4(), port_id=uuid4()) + path

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        answer = await client.request(method, url, json={})
    assert answer.status_code == status, answer.text
