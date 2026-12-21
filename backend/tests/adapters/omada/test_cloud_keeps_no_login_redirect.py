"""Only a local session reads a refused login redirect as its expiry (S13 follow-up).

the helper that keeps Omada's own login redirect, refused by
a route that cannot follow it, as the answer had no cloud-mode guard. A cloud request
(an access token, no session page) redirected to a matching login path took the
redirect as its answer, skipped the session recovery and became an ordinary API
error, with the endpoint fallback that follows one.
"""

from __future__ import annotations

import inspect

import httpx
import pytest

from app.adapters.omada import client as omada_client
from app.adapters.omada.client import _login_redirect_kept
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


def test_every_request_path_that_runs_in_cloud_mode_says_which() -> None:
    """The request paths that serve both modes pass ``local``; the session checks that
    return early for a cloud client keep the default."""
    source = inspect.getsource(omada_client.OmadaApiClient)
    calls = source.count("await _login_redirect_kept(")
    assert calls >= 4
    assert source.count("local=not self.config.is_cloud") == 2
