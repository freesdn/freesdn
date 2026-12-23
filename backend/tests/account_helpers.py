# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An organization with accounts, and the real app on the test's own session.

Everything is written through ``db_session`` and rolled back after the test.
"""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.security import get_password_hash
from app.db import get_session
from app.main import app
from app.models.core import Organization, User

PASSWORD = "Correct-Horse-9!"
_HASH = get_password_hash(PASSWORD)


class SameSession:
    """A session factory that gives out the test's session, and leaves it open."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    def __call__(self) -> SameSession:
        return self

    async def __aenter__(self) -> AsyncSession:
        return self._session

    async def __aexit__(self, *_exc: object) -> bool:
        return False


def use_session(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> None:
    """The app, and the audit writes it makes in sessions of their own, use this one."""

    async def _session() -> Any:
        yield db_session

    monkeypatch.setitem(app.dependency_overrides, get_session, _session)
    monkeypatch.setattr("app.db.session.audit_session_factory", SameSession(db_session))


def sign_in_as(user: User, monkeypatch: pytest.MonkeyPatch, *permissions: str) -> None:
    """Let the routes see this account, without a sign-in."""
    principal = CurrentUser(user, permissions=list(permissions))
    monkeypatch.setitem(app.dependency_overrides, get_current_active_user, lambda: principal)


async def organization(db_session: AsyncSession) -> Organization:
    org = Organization(id=uuid4(), name="Accounts", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    return org


async def account(
    db_session: AsyncSession, org: Organization | None, role: str = "operator", **fields: Any
) -> User:
    tag = uuid4().hex[:12]
    values = {
        "email": f"acc-{tag}@example.com",
        "username": f"acc-{tag}",
        "full_name": "Account Probe",
        "hashed_password": _HASH,
        "is_active": True,
        "is_verified": True,
        "language": "en",
        "token_version": 1,
        **fields,
    }
    user = User(id=uuid4(), organization_id=org.id if org else None, role=role, **values)
    db_session.add(user)
    await db_session.flush()
    return user


def fresh_address() -> str:
    """A client address no other test used: the rate limits count per address."""
    number = secrets.randbelow(2**17 - 2) + 1
    return f"198.{18 + (number >> 16)}.{number >> 8 & 255}.{number & 255}"


def client_from(address: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(address, 41000))
    return httpx.AsyncClient(transport=transport, base_url="http://test")


def request_from(address: str) -> Any:
    return SimpleNamespace(
        client=SimpleNamespace(host=address),
        headers={"user-agent": "pytest-agent"},
        url=SimpleNamespace(path="/api/v1/auth/login"),
    )


async def sign_in(address: str, login: str, password: str = PASSWORD) -> httpx.Response:
    async with client_from(address) as client:
        return await client.post("/api/v1/auth/login", json={"login": login, "password": password})


@asynccontextmanager
async def signed_in(user: User, address: str | None = None) -> AsyncIterator[httpx.AsyncClient]:
    """A client with a real sign-in of this account, from an address of its own."""
    async with client_from(address or fresh_address()) as client:
        answer = await client.post(
            "/api/v1/auth/token", data={"username": user.email, "password": PASSWORD}
        )
        assert answer.status_code == 200, answer.text
        client.headers["Authorization"] = "Bearer " + answer.json()["access_token"]
        client.cookies.clear()
        yield client
