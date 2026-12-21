# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A signed provisioning URL serves one fetch (N2, 27.01).

Within its 24 h lifetime a signed ``cfg<MAC>.xml?sig=`` URL served the phone's
config, SIP password included, as often as anyone asked: one copied from a proxy
log, a browser history or a phone's settings was a reusable credential for a
day. Each token now carries a random nonce, and the first fetch claims it in
Valkey until the token expires; a second fetch with it is refused, and so is a
signed fetch while Valkey does not answer. No database: the session is a
stand-in, and Valkey a dict.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.modules.voip import provisioning_auth
from app.modules.voip.provisioning_auth import (
    SIGNATURE_MAX_LIFETIME,
    generate_provisioning_signature,
    release_signature_claim,
    resolve_provisioning_request,
    verify_hmac,
)

MAC = "00:0b:82:aa:bb:cc"


class _Valkey:
    """``SET NX EX``, the one call the claim makes, over a shared dict."""

    def __init__(self, state: dict) -> None:
        self._state = state

    async def set(self, key: str, value: str, *, nx: bool = False, ex: int | None = None):
        if self._state["mode"] == "down":
            raise ConnectionError("Valkey is down")
        if self._state["mode"] == "stalled":
            await asyncio.sleep(5)
        if nx and key in self._state["store"]:
            return None
        self._state["store"][key] = ex
        return True

    async def delete(self, key: str) -> int:
        if self._state["mode"] == "down":
            raise ConnectionError("Valkey is down")
        return 1 if self._state["store"].pop(key, None) is not None else 0

    async def aclose(self) -> None:
        self._state["closed"] += 1


@pytest.fixture
def valkey(monkeypatch) -> dict:
    state: dict = {"mode": "up", "store": {}, "closed": 0, "opened": 0}

    def get_async_redis(*_args, **_kwargs) -> _Valkey:
        state["opened"] += 1
        return _Valkey(state)

    monkeypatch.setattr("app.core.redis_client.get_async_redis", get_async_redis)
    return state


def _request(host: str, sig: str | None) -> SimpleNamespace:
    return SimpleNamespace(
        client=SimpleNamespace(host=host),
        query_params={"sig": sig} if sig else {},
        headers={},
    )


def _session() -> AsyncMock:
    """The phone and its site; the site has no subnet, so only a signature serves."""
    phone = MagicMock()
    phone.mac_address = MAC
    phone.site_id = "site-uuid"
    phone.deleted_at = None
    phone.provisioning_open_until = None
    phone.ip_address = "192.168.50.77"
    site = MagicMock()
    site.id = "site-uuid"
    site.organization_id = "org-uuid"
    site.deleted_at = None
    site.subnets = []
    site.voip_zero_touch_provisioning = True
    phone_result = MagicMock()
    phone_result.scalar_one_or_none.return_value = phone
    site_result = MagicMock()
    site_result.scalar_one_or_none.return_value = site
    session = AsyncMock()
    session.execute = AsyncMock(side_effect=[phone_result, site_result])
    return session


async def _fetch(sig: str | None, host: str = "203.0.113.5"):
    return await resolve_provisioning_request(_request(host, sig), _session(), MAC)


async def test_a_signed_url_serves_one_fetch(valkey) -> None:
    sig = generate_provisioning_signature(MAC)
    first = await _fetch(sig)
    assert first is not None and first.auth_method == "hmac"
    # The same URL again, from the phone's own address or anywhere else: refused.
    assert await _fetch(sig, host="192.168.50.77") is None
    assert await _fetch(sig) is None


async def test_a_new_url_for_the_same_phone_still_works(valkey) -> None:
    used = generate_provisioning_signature(MAC)
    fresh = generate_provisioning_signature(MAC)
    assert used != fresh  # issued in the same second, still two URLs
    assert await _fetch(used) is not None
    assert await _fetch(used) is None
    ctx = await _fetch(fresh)
    assert ctx is not None and ctx.auth_method == "hmac"


async def test_a_signed_fetch_is_refused_while_valkey_does_not_answer(valkey, monkeypatch) -> None:
    valkey["mode"] = "down"
    assert await _fetch(generate_provisioning_signature(MAC)) is None
    monkeypatch.setattr(provisioning_auth, "_SIGNATURE_CLAIM_TIMEOUT", 0.05)
    valkey["mode"] = "stalled"
    assert await _fetch(generate_provisioning_signature(MAC)) is None
    assert valkey["closed"] == valkey["opened"] == 2


async def test_the_claim_is_kept_until_the_token_expires(valkey) -> None:
    sig = generate_provisioning_signature(MAC)
    assert await _fetch(sig) is not None
    ((key, keep),) = valkey["store"].items()
    expires, nonce, digest = sig.split(".")
    # Keyed on the phone and the nonce; the HMAC itself is not stored.
    assert key.endswith(f"{MAC}:{nonce}") and digest not in key
    lifetime = int(SIGNATURE_MAX_LIFETIME.total_seconds())
    assert lifetime + 55 <= keep <= lifetime + 61
    assert valkey["closed"] == valkey["opened"] == 1


async def test_a_bad_signature_claims_nothing(valkey) -> None:
    expires, nonce, _digest = generate_provisioning_signature(MAC).split(".")
    assert await _fetch(f"{expires}.{nonce}.{'0' * 64}") is None
    assert valkey["opened"] == 0 and valkey["store"] == {}


def test_a_token_without_a_nonce_is_refused() -> None:
    """The format before the nonce, signed with the real key, no longer verifies."""
    from app.core.config import settings

    expires = int(datetime.now(UTC).timestamp()) + 3600
    key = (settings.SECRET_KEY + settings.ENCRYPTION_SALT).encode("utf-8")
    digest = hmac.new(key, f"{MAC}|{expires}".encode("ascii"), hashlib.sha256).hexdigest()
    assert verify_hmac(MAC, f"{expires}.{digest}") is False
    assert verify_hmac(MAC, generate_provisioning_signature(MAC)) is True


# E75: the token was claimed before the config was built, so a fetch that found no
# config (404) or failed building it (500) used it up and served nothing.


async def _serve(sig: str | None, built):
    """The endpoint, with the config build answering ``built`` (a value or an error)."""
    from app.modules.voip.api import serve_phone_config

    async def get_config_for_mac(_self, _mac):
        if isinstance(built, Exception):
            raise built
        return built

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "app.modules.voip.provisioning.ProvisioningService.get_config_for_mac",
            get_config_for_mac,
        )
        return await serve_phone_config("000b82aabbcc", _request("203.0.113.5", sig), _session())


async def test_a_fetch_that_found_no_config_gives_the_url_back(valkey) -> None:
    from fastapi import HTTPException

    sig = generate_provisioning_signature(MAC)
    with pytest.raises(HTTPException) as refused:
        await _serve(sig, None)
    assert refused.value.status_code == 404
    assert valkey["store"] == {}, "a fetch that served nothing used the URL up"

    served = await _serve(sig, ("<gs_provision/>", "application/xml"))
    assert served.body == b"<gs_provision/>"
    # Served once now: the same URL again is refused.
    with pytest.raises(HTTPException):
        await _serve(sig, ("<gs_provision/>", "application/xml"))


async def test_a_fetch_whose_build_failed_gives_the_url_back(valkey) -> None:
    sig = generate_provisioning_signature(MAC)
    with pytest.raises(OSError):
        await _serve(sig, OSError("volume full"))
    assert valkey["store"] == {}
    assert await _fetch(sig) is not None


async def test_a_served_fetch_keeps_its_claim(valkey) -> None:
    sig = generate_provisioning_signature(MAC)
    await _serve(sig, ("<gs_provision/>", "application/xml"))
    assert len(valkey["store"]) == 1
    assert await _fetch(sig) is None


async def test_a_release_while_valkey_is_down_keeps_the_url_refused(valkey) -> None:
    sig = generate_provisioning_signature(MAC)
    ctx = await _fetch(sig)
    valkey["mode"] = "down"
    await release_signature_claim(ctx)  # logged, never raised
    valkey["mode"] = "up"
    assert await _fetch(sig) is None


async def test_an_unsigned_fetch_has_nothing_to_give_back(valkey) -> None:
    ctx = provisioning_auth.ProvisioningContext(
        phone=None, site=None, organization_id=None, mac=MAC, auth_method="subnet"
    )
    await release_signature_claim(ctx)
    assert valkey["opened"] == 0
