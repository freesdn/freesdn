"""A plugin is downloaded over HTTPS only.

Security review 2026-12-12: an unscoped super admin could install a plugin from an
``http://`` address. A plugin is code this server runs, and over plain http anyone on
the path could swap the archive. The marketplace catalog already refused http://
download addresses; the direct install did not.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import plugins as endpoints


@pytest.mark.parametrize(
    "url",
    [
        "http://plugins.example/p.zip",
        "HTTP://plugins.example/p.zip",
        "ftp://plugins.example/p.zip",
        "file:///tmp/p.zip",
    ],
)
async def test_a_plugin_address_that_is_not_https_is_refused_before_any_lookup(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    def _no_lookup(*_a: object, **_k: object) -> object:
        raise AssertionError("resolved a refused address")

    monkeypatch.setattr("app.core.security_utils._resolve_and_validate", _no_lookup)
    with pytest.raises(HTTPException) as caught:
        await endpoints._download_plugin_archive(url)
    assert caught.value.status_code == 400
    assert "https://" in caught.value.detail
