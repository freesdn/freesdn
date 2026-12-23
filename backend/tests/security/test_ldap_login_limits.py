"""LDAP login is held to the same guessing limits as the local login.

/sso/ldap/authenticate skipped both the per-address
limit and the per-name failure window, so a directory password could be guessed at the
speed of the directory. These tests drive the route itself against the real counter
store, each with its own address and name so earlier runs leave nothing behind.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException, Response
from starlette.requests import Request

from app.api.v1.endpoints import sso as sso_routes
from app.api.v1.endpoints.auth import WRONG_LOGIN
from app.models.sso import SSOProtocol
from app.schemas.sso import LDAPAuthRequest
from app.services.sso import SSOAuthError


def _request(ip: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/sso/ldap/authenticate",
            "query_string": b"",
            "headers": [],
            "client": (ip, 0),
        }
    )


class _Directory:
    """Stands in for the provider lookup and the bind; counts the binds."""

    def __init__(self) -> None:
        self.binds = 0
        self.accept = False


class _Db:
    async def commit(self) -> None:
        return None


@pytest.fixture
def directory(monkeypatch: pytest.MonkeyPatch) -> _Directory:
    d = _Directory()

    async def get_provider_by_slug(_svc: Any, slug: str) -> Any:
        return SimpleNamespace(
            protocol=SSOProtocol.LDAP, status=SimpleNamespace(value="active"), slug=slug
        )

    async def ldap_authenticate(_svc: Any, _provider: Any, _user: str, _pw: str) -> Any:
        d.binds += 1
        if not d.accept:
            raise SSOAuthError(WRONG_LOGIN)
        return SimpleNamespace(
            require_mfa=True, access_token=None, refresh_token=None, authenticated=False
        )

    monkeypatch.setattr(sso_routes.SSOService, "get_provider_by_slug", get_provider_by_slug)

    async def not_blocked(_session: Any, _request: Any) -> None:
        return None

    monkeypatch.setattr(sso_routes.SSOService, "ldap_authenticate", ldap_authenticate)
    monkeypatch.setattr("app.api.v1.endpoints.auth.refuse_blocked_address", not_blocked)
    return d


def _ip() -> str:
    n = uuid.uuid4().int
    return f"10.{(n >> 16) % 250}.{(n >> 8) % 250}.{n % 250 + 1}"


async def _try(ip: str, name: str) -> int:
    body = LDAPAuthRequest(provider_slug="corp", username=name, password="wrong-guess")
    try:
        await sso_routes.ldap_authenticate(body, _request(ip), Response(), db=_Db())  # type: ignore[arg-type]
    except HTTPException as exc:
        return exc.status_code
    return 200


async def test_one_address_gets_five_tries_a_minute(directory: _Directory) -> None:
    ip = _ip()
    answers = [await _try(ip, f"user-{uuid.uuid4().hex[:8]}") for _ in range(6)]
    assert answers[:5] == [401] * 5
    assert answers[5] == 429
    assert directory.binds == 5  # the sixth guess never reached the directory


async def test_one_name_gets_twenty_failures_then_the_wrong_password_answer(
    directory: _Directory,
) -> None:
    name = f"alice-{uuid.uuid4().hex[:8]}"
    for _ in range(20):
        assert await _try(_ip(), name) == 401
    assert directory.binds == 20
    # The 21st, from a fresh address, answers like a wrong password and binds nothing.
    with pytest.raises(HTTPException) as caught:
        body = LDAPAuthRequest(provider_slug="corp", username=name, password="x")
        await sso_routes.ldap_authenticate(body, _request(_ip()), Response(), db=_Db())  # type: ignore[arg-type]
    assert caught.value.status_code == 401
    assert caught.value.detail == WRONG_LOGIN
    assert directory.binds == 20
    # Spelling the name in another case is the same name.
    assert await _try(_ip(), name.upper()) == 401
    assert directory.binds == 20


async def test_a_good_bind_clears_the_name_and_a_local_name_is_not_counted(
    directory: _Directory,
) -> None:
    from app.api.v1.endpoints.auth import check_auth_user_rate_limit

    name = f"bob-{uuid.uuid4().hex[:8]}"
    for _ in range(19):
        assert await _try(_ip(), name) == 401
    # Directory failures do not touch the local login's window for the same name.
    assert await check_auth_user_rate_limit(name) is False
    directory.accept = True
    assert await _try(_ip(), name) == 200
    directory.accept = False
    for _ in range(20):
        assert await _try(_ip(), name) == 401
    assert directory.binds == 19 + 1 + 20
