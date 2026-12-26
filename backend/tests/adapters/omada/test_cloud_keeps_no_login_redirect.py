"""Only a local session reads a refused login redirect as its expiry (S13 follow-up).

the helper that keeps Omada's own login redirect, refused by
a route that cannot follow it, as the answer had no cloud-mode guard. A cloud request
(an access token, no session page) redirected to a matching login path took the
redirect as its answer, skipped the session recovery and became an ordinary API
error, with the endpoint fallback that follows one.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.adapters.omada.client import (
    OmadaApiClient,
    OmadaClientConfig,
    _login_redirect_kept,
)
from app.adapters.omada.exceptions import OmadaConnectionError, OmadaSessionExpiredError
from app.core.http_client import RedirectNotFollowed


def _refused_login_redirect() -> RedirectNotFollowed:
    request = httpx.Request("GET", "https://omada.invalid/cid-1/api/v2/sites")
    response = httpx.Response(302, headers={"location": "/cid-1/login"}, request=request)
    return RedirectNotFollowed("refused", request=request, response=response)


async def _raises(exc: BaseException) -> httpx.Response:
    raise exc


async def test_a_local_session_keeps_its_login_redirect() -> None:
    refused = _refused_login_redirect()
    kept = await _login_redirect_kept(_raises(refused), "cid-1", local=True)
    assert kept is refused.response


async def test_a_cloud_request_does_not_keep_a_login_redirect() -> None:
    refused = _refused_login_redirect()
    with pytest.raises(RedirectNotFollowed) as raised:
        await _login_redirect_kept(_raises(refused), "cid-1", local=False)
    assert raised.value is refused


def _client(mode: str) -> tuple[OmadaApiClient, AsyncMock]:
    client = OmadaApiClient(
        OmadaClientConfig(
            mode=mode,
            host="omada.invalid",
            username="operator",
            password="synthetic",
            client_id="cid",
            client_secret="synthetic",
            omada_id="cid-1",
            cloud_region="us",
            retry_backoff=0.0,
        )
    )
    http = MagicMock(is_closed=False)
    http.request = AsyncMock(side_effect=_refused_login_redirect())
    client._http, client._logged_in, client._controller_id = http, True, "cid-1"
    client._access_token, client._token_expires_at = "access", float("inf")
    client._ensure_session = AsyncMock()
    client._rate_limiter.acquire = AsyncMock(return_value=True)
    client._reauthenticate = AsyncMock()
    return client, client._reauthenticate


@pytest.mark.parametrize("path", ["_request", "_download_file"])
@pytest.mark.parametrize("mode", ["cloud", "local"])
async def test_the_paths_of_both_modes_tell_them_apart(mode: str, path: str) -> None:
    """Asked through the client, both ways it sends in cloud mode: there the refused
    redirect is a failed connection, for a local session it is an ended one and FreeSDN
    logs in again. (This counted lines of the source before.)"""
    client, logged_in_again = _client(mode)
    args = ("GET", "/sites") if path == "_request" else ("/files/backup",)

    with pytest.raises(OmadaConnectionError if mode == "cloud" else OmadaSessionExpiredError):
        await getattr(client, path)(*args)

    assert logged_in_again.await_count == (0 if mode == "cloud" else 1)
