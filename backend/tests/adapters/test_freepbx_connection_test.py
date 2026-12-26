# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E257: a FreePBX connection test says "successful" only when something connected.

``FreePBXRestClient.connect`` goes on without a login when the web interface cannot be
reached (AMI/ARI-only mode), and the connection test took that for a connected REST
interface: a PBX that answered nothing at all tested as "FreePBX connection successful".
All offline: AMI and ARI are fakes, the REST client is the real one with its web login
replaced.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.freepbx import adapter as adapter_mod
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.freepbx.exceptions import (
    AMIConnectionError,
    FreePBXAuthError,
    FreePBXConnectionError,
)
from app.adapters.freepbx.rest_client import FreePBXRestClient

REASON = "Cannot reach FreePBX at pbx.example.test: certificate refused"


class _Down:
    """An AMI or ARI client whose PBX does not answer."""

    connected = False

    def __init__(self, **kw: Any) -> None:
        self.username, self.port = kw.get("username"), kw.get("port", 0)
        self.secret, self.password = kw.get("secret"), kw.get("password")

    async def connect(self) -> None:
        raise AMIConnectionError("no answer")

    async def disconnect(self) -> None:
        return None


class _AmiUp(_Down):
    async def connect(self) -> None:
        return None

    async def ping(self) -> bool:
        return True

    async def get_version(self) -> str:
        return "22.0.0"


@pytest.fixture
def web_login(monkeypatch: pytest.MonkeyPatch) -> dict[str, Exception | None]:
    """What the real REST client's web login does: fail with this error, or work."""
    outcome: dict[str, Exception | None] = {"error": FreePBXConnectionError(REASON)}

    async def _login(_self: FreePBXRestClient) -> None:
        if outcome["error"]:
            raise outcome["error"]

    async def _modules(_self: FreePBXRestClient) -> dict[str, bool]:
        return {"extensions": True}

    monkeypatch.setattr(FreePBXRestClient, "_web_login", _login)
    monkeypatch.setattr(FreePBXRestClient, "check_availability", _modules)
    monkeypatch.setattr(adapter_mod, "AMIClient", _Down)
    monkeypatch.setattr(adapter_mod, "ARIClient", _Down)
    return outcome


def _pbx() -> FreePBXAdapter:
    return FreePBXAdapter(host="10.0.0.20", username="admin", password="x")


async def test_a_pbx_that_answers_nothing_fails_the_test(web_login) -> None:
    """E257: fails on the old test, which answered success."""
    result = await _pbx().test_connection()

    assert result.success is False
    assert (result.error or "").startswith("All interfaces failed")
    assert REASON in (result.error or "")


async def test_ami_alone_still_passes_and_names_the_web_error(web_login, monkeypatch) -> None:
    """E257: AMI/ARI-only mode is a working connection, with the web login's reason."""
    monkeypatch.setattr(adapter_mod, "AMIClient", _AmiUp)

    result = await _pbx().test_connection()

    assert result.success is True
    assert result.data["ami"]["connected"] is True
    assert result.data["rest"] == {"connected": False, "error": REASON}


async def test_a_web_login_that_works_passes(web_login) -> None:
    web_login["error"] = None

    result = await _pbx().test_connection()

    assert result.success is True
    assert result.data["rest"] == {"connected": True, "modules": {"extensions": True}}


async def test_the_client_keeps_the_reason_until_a_login_works(web_login) -> None:
    """E257: ``connect`` still does not raise; it keeps why there is no login."""
    rest = FreePBXRestClient(host="10.0.0.20", username="admin", password="x")
    try:
        await rest.connect()
        assert rest.connected and not rest.api_available
        assert rest.last_connect_error is web_login["error"]

        await rest.disconnect()
        web_login["error"] = None
        await rest.connect()
        assert rest.api_available and rest.last_connect_error is None
    finally:
        await rest.disconnect()


@pytest.mark.parametrize("password", ["", "x"])
async def test_an_api_that_is_down_is_no_wrong_password(web_login, monkeypatch, password) -> None:
    """E1504: with no web password saved, an empty one was sent, and its refusal hid that
    the API did not answer. AMI, which was up, was not used either."""
    web_login["error"] = refused = FreePBXAuthError("FreePBX web login failed: invalid credentials")
    down = FreePBXConnectionError(REASON)

    async def _no_token(_self: FreePBXRestClient) -> None:
        raise down

    monkeypatch.setattr(FreePBXRestClient, "_oauth2_login", _no_token)
    rest = FreePBXRestClient(
        host="10.0.0.20",
        username="admin",
        password=password,
        api_client_id="client",
        api_client_secret="secret",
    )
    try:
        if password:  # a saved web password is still tried, and is really wrong
            with pytest.raises(FreePBXAuthError) as failed:
                await rest.connect()
            assert failed.value is refused
        else:
            await rest.connect()
            assert rest.connected and not rest.api_available
            assert rest.last_connect_error is down
    finally:
        await rest.disconnect()


async def test_the_adapter_says_why_no_interface_connected(web_login) -> None:
    """E257: the adapter's own "All interfaces failed" names the reason too."""
    with pytest.raises(FreePBXConnectionError, match="All interfaces failed") as failed:
        await _pbx().connect()

    assert REASON in str(failed.value)
    assert failed.value.__cause__ is web_login["error"]


async def test_the_pbx_page_shows_a_failed_test_with_its_reason(web_login) -> None:
    """E257: the "Test connection" reply of a PBX nobody answers for."""
    from app.modules.voip.service import VoIPService

    service = VoIPService.__new__(VoIPService)
    service.db = None
    result = await service.test_pbx_connection(
        pbx_type="freepbx", ip_address="10.0.0.20", api_username="admin", api_password="x"
    )

    assert result["status"] == "failed", result
    assert "All interfaces failed" in result["message"]
    assert "certificate refused" in result["message"]


async def test_the_pbx_page_does_not_say_that_ami_answered_when_only_the_web_did(web_login) -> None:
    """The reply had a tick for AMI in every test that passed."""
    from app.modules.voip.service import VoIPService

    web_login["error"] = None
    service = VoIPService.__new__(VoIPService)
    service.db = None
    result = await service.test_pbx_connection(
        pbx_type="freepbx", ip_address="10.0.0.20", api_username="admin", api_password="x"
    )

    assert result["status"] == "success", result
    assert result["message"].endswith("AMI: ✗, ARI: ✗, REST: ✓")
