"""Signing out one session ends the camera media it opened.

Security review 2026-12-12: the camera media routes checked token_version only, so a
single-device sign-out (DELETE /auth/sessions/{id}, which leaves token_version as it
was) still let that session's token, and the 60-second stream tokens it minted, fetch
snapshots and open feeds; and the progressive fMP4 feed was never rechecked once open.
The MJPEG feed's recheck is in tests/security/test_camera_mjpeg_session_revalidation.py.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app.api.v1.endpoints import websocket as realtime
from app.core import dependencies, session_revocation
from app.core.security import create_access_token, verify_token
from app.modules.cameras import api as cameras_api


def _media_request(bearer: str | None = None) -> Request:
    headers = [(b"authorization", f"Bearer {bearer}".encode())] if bearer else []
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/cameras/x/snapshot",
            "query_string": b"",
            "headers": headers,
            "client": ("192.0.2.1", 0),
        }
    )


@pytest.fixture
def account(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        is_active=True,
        token_version=0,
        role="viewer",
        site_access=[],
    )
    signed_out: set[str] = set()

    async def _user(_session: Any, _user_id: Any) -> Any:
        return user

    async def _permissions(_user: Any) -> set[str]:
        return set()

    async def _revoked(_session: Any, jti: str) -> bool:
        return jti in signed_out

    monkeypatch.setattr(dependencies, "_get_user_by_id", _user)
    monkeypatch.setattr(dependencies, "_load_user_permissions", _permissions)
    monkeypatch.setattr(session_revocation, "is_session_revoked_for_access_jti", _revoked)
    return SimpleNamespace(user=user, signed_out=signed_out)


async def _sign_in(user: Any) -> tuple[str, str]:
    token = create_access_token(subject=str(user.id), token_version=0)
    claims = await verify_token(token, token_type="access")
    assert claims and claims.get("jti")
    return token, str(claims["jti"])


def _stream_token(user: Any, camera_id: Any, sign_in: str) -> str:
    return create_access_token(
        subject=str(user.id),
        expires_delta=timedelta(seconds=60),
        token_version=0,
        extra_claims={
            "org_id": str(user.organization_id),
            "scope": "stream",
            "camera_id": str(camera_id),
            "sjti": sign_in,
        },
    )


async def test_a_stream_token_names_the_sign_in_that_minted_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cameras_api, "_enforce_camera_access", AsyncMock())
    caller = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        user=SimpleNamespace(token_version=0),
        token_claims={"jti": "the-sign-in", "tv": 0},
    )
    out = await cameras_api.create_stream_token(uuid4(), caller, None)  # type: ignore[arg-type]
    claims = await verify_token(out["token"], token_type="access")
    assert claims is not None
    assert claims["scope"] == "stream"
    assert claims["sjti"] == "the-sign-in"


async def test_a_signed_out_session_fetches_no_media(account: SimpleNamespace) -> None:
    camera_id = uuid4()
    token, sign_in = await _sign_in(account.user)
    stream = _stream_token(account.user, camera_id, sign_in)

    # Signed in: both the session's own token and its stream token are taken.
    assert await cameras_api._authenticate_media_request(_media_request(token), None, None)  # type: ignore[arg-type]
    assert await cameras_api._authenticate_media_request(
        _media_request(),
        None,
        stream,
        camera_id=camera_id,  # type: ignore[arg-type]
    )

    account.signed_out.add(sign_in)  # DELETE /auth/sessions/{id}: token_version unchanged
    for request, query in ((_media_request(token), None), (_media_request(), stream)):
        with pytest.raises(HTTPException) as caught:
            await cameras_api._authenticate_media_request(
                request,
                None,
                query,
                camera_id=camera_id,  # type: ignore[arg-type]
            )
        assert caught.value.status_code == 401

    # Another device of the same account stays signed in.
    other, _ = await _sign_in(account.user)
    assert await cameras_api._authenticate_media_request(_media_request(other), None, None)  # type: ignore[arg-type]


async def test_a_running_fmp4_feed_ends_when_its_session_is_signed_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    camera = SimpleNamespace(id=uuid4(), organization_id=uuid4(), deleted_at=None, channel_id=1)
    viewer = SimpleNamespace(
        id=uuid4(),
        organization_id=camera.organization_id,
        token_claims={"tv": 3, "scope": "stream", "jti": "stream-own", "sjti": "the-sign-in"},
    )
    state = SimpleNamespace(live=True, checks=[])

    async def _revalidate(info: Any) -> bool:
        state.checks.append(info.access_jti)
        return state.live

    async def _endless() -> Any:
        while True:
            yield b"\x00" * 65536
            await asyncio.sleep(0)

    def _go2rtc(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=_endless())

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(_go2rtc), **kw),
    )
    monkeypatch.setattr(cameras_api, "_authenticate_media_request", AsyncMock(return_value=viewer))
    monkeypatch.setattr(cameras_api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(
        cameras_api,
        "_resolve_credentials",
        AsyncMock(return_value=("192.0.2.90", 554, "viewer", "synthetic")),
    )
    monkeypatch.setattr(cameras_api, "_ensure_go2rtc_stream", AsyncMock())
    monkeypatch.setattr(realtime, "_WS_REVALIDATION_INTERVAL_SECONDS", 0)
    monkeypatch.setattr(realtime, "_revalidate_ws_session", _revalidate)
    monkeypatch.setattr(cameras_api, "_may_still_watch", AsyncMock(return_value=True))

    request = SimpleNamespace(cookies={}, headers={}, is_disconnected=AsyncMock(return_value=False))
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    response = await cameras_api.live_stream_mp4(
        camera.id,
        request,
        service,
        SimpleNamespace(close=AsyncMock()),  # type: ignore[arg-type]
        quality="sub",
        token=None,
    )
    chunks = response.body_iterator
    first = [await anext(chunks) for _ in range(3)]
    assert all(len(c) == 65536 for c in first)

    state.live = False
    rest: list[Any] = []
    async for chunk in chunks:
        rest.append(chunk)
        if len(rest) > 30:  # the old feed never ended; stop reading it
            break
    await chunks.aclose()  # type: ignore[attr-defined]

    assert rest == [], "the feed ends at the next check, not when the browser leaves"
    # The check asked for the sign-in the stream token speaks for, not its own id.
    assert state.checks and state.checks[-1] == "the-sign-in"
