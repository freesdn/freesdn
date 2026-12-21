"""The Omada Open API token never travels in the request address.

Security review 2026-12-12: `GET /gateway-openapi/{id}/sites` took the Omada access
token as an `access_token` query parameter, which nginx's access log and the request
trace keep. The Authorization header it pointed to instead carries FreeSDN's own
sign-in for a session or JWT caller, so the parameter was the only way that worked.
"""

from __future__ import annotations

import time
from typing import Any
from uuid import uuid4

import jwt
import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app.api.v1.endpoints import adapter_omada_open_api as route
from app.core.config import settings


def _request(query: str = "", *, api_key: bool = False) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/gateway-openapi/x/sites",
            "query_string": query.encode(),
            "headers": [(b"x-api-key", b"fsdn_key")] if api_key else [],
        }
    )


def _freesdn_token(**claims: Any) -> str:
    """A token signed with FreeSDN's own key, as its sign-in hands out."""
    now = int(time.time())
    body = {"sub": str(uuid4()), "type": "access", "iat": now, "exp": now + 900}
    body.update(claims)
    return jwt.encode(body, settings.jwt_signing_key, algorithm=settings.ALGORITHM)


@pytest.fixture
def controller(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The controller call; records each token it is given."""
    given: list[str] = []

    async def _sites(*, access_token: str, page: int, page_size: int) -> list[Any]:
        given.append(access_token)
        return []

    async def _get_controller(self: Any, *_a: Any) -> object:
        return object()

    async def _get_client(self: Any, _ctrl: Any) -> object:
        return object()

    monkeypatch.setattr(route._OpenApiService, "_get_controller", _get_controller)
    monkeypatch.setattr(route._OpenApiService, "_get_client", _get_client)
    monkeypatch.setattr(route._OpenApiService, "_client_method", lambda *_a: _sites)
    return given


class _User:
    organization_id = uuid4()


async def _sites(request: Request, **headers: Any) -> Any:
    return await route.open_api_sites(
        uuid4(),
        request,
        _User(),  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        omada_token=headers.get("omada_token"),
        authorization=headers.get("authorization"),
        page=1,
        page_size=100,
    )


@pytest.mark.parametrize("query", ["access_token=abc", "access_token=", "page=1&access_token=x"])
async def test_a_token_in_the_address_is_refused(controller: list[str], query: str) -> None:
    with pytest.raises(HTTPException) as caught:
        await _sites(_request(query), omada_token="header-token")
    assert caught.value.status_code == 400
    assert "X-Omada-Access-Token" in caught.value.detail
    assert controller == []


async def test_the_dedicated_header_carries_the_token(controller: list[str]) -> None:
    await _sites(_request(), omada_token=" header-token ")
    assert controller == ["header-token"]


async def test_the_dedicated_header_wins_over_a_sign_in_bearer(controller: list[str]) -> None:
    # A JWT caller's Authorization header is FreeSDN's own sign-in, never the Omada token.
    await _sites(_request(), omada_token="omada", authorization="Bearer freesdn-sign-in")
    assert controller == ["omada"]


async def test_an_api_key_caller_may_still_use_authorization(controller: list[str]) -> None:
    await _sites(_request(api_key=True), authorization="Bearer omada")
    assert controller == ["omada"]


# Security review 2026-12-17: with X-Omada-Access-Token left out, a session or JWT
# caller's own Authorization header (FreeSDN's sign-in) went to the controller.


async def test_a_sign_in_bearer_never_goes_to_the_controller(controller: list[str]) -> None:
    with pytest.raises(HTTPException) as caught:
        await _sites(_request(), authorization=f"Bearer {_freesdn_token()}")
    assert caught.value.status_code == 400
    assert "X-Omada-Access-Token" in caught.value.detail
    assert controller == []


async def test_without_an_api_key_authorization_is_not_the_omada_token(
    controller: list[str],
) -> None:
    with pytest.raises(HTTPException) as caught:
        await _sites(_request(), authorization="Bearer omada")
    assert caught.value.status_code == 400
    assert controller == []


@pytest.mark.parametrize(
    "claims",
    [{}, {"type": "refresh"}, {"exp": 1, "iat": 0}, {"aud": "elsewhere", "iss": "x"}],
    ids=["access", "refresh", "expired", "other-audience"],
)
async def test_a_token_freesdn_signed_is_refused_beside_an_api_key(
    controller: list[str], claims: dict[str, Any]
) -> None:
    with pytest.raises(HTTPException) as caught:
        await _sites(_request(api_key=True), authorization=f"Bearer {_freesdn_token(**claims)}")
    assert caught.value.status_code == 400
    assert controller == []


async def test_no_token_is_a_401_that_names_the_header(controller: list[str]) -> None:
    with pytest.raises(HTTPException) as caught:
        await _sites(_request())
    assert caught.value.status_code == 401
    assert "X-Omada-Access-Token" in caught.value.detail
    assert controller == []
