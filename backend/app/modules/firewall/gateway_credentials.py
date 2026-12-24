# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which credentials a gateway vendor accepts, how they are stored, and how a
stored set becomes the adapter's ``username`` / ``password`` arguments.

OPNsense takes an API key and secret; MikroTik and OpenWrt a username and
password. pfSense (REST API package v2) takes ONE of two sets:

* an API key alone, sent as ``X-API-Key`` (v2 keys have no secret), or
* a local pfSense user's username and password, sent as HTTP Basic.

Stored shapes for pfSense: ``{"api_key": ...}`` or ``{"username": ...,
"password": ...}``. Gateways saved before the REST API v2 port may hold
``{"api_key", "api_secret"}``; the adapter reads that pair as username and
password (HTTP Basic), exactly as before, so they keep their behaviour.

Every builder that turns a stored gateway into an adapter goes through
:func:`adapter_login`, so the pfSense mapping lives in one place.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

__all__ = [
    "PFSENSE_CREDENTIALS_HINT",
    "adapter_login",
    "merged_credentials",
    "pfsense_credential_problem",
    "stored_credentials",
]

PFSENSE_CREDENTIALS_HINT = (
    "pfSense needs either a REST API key alone (REST API v2 keys have no secret) "
    "or a local pfSense username and password"
)


def _vendor(vendor: Any) -> str:
    return str(getattr(vendor, "value", vendor) or "").lower()


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def adapter_login(vendor: Any, creds: Mapping[str, Any] | None) -> tuple[str, str]:
    """The ``(username, password)`` arguments for the vendor's adapter.

    pfSense: a stored username + password wins (HTTP Basic); otherwise the API
    key goes in the username slot with the stored secret, if any, as the
    password: a key alone is sent as ``X-API-Key``, a legacy key + secret pair
    as HTTP Basic (see ``app.adapters.pfsense.adapter._client_credentials``).
    """
    creds = creds or {}
    v = _vendor(vendor)
    if v == "pfsense":
        username, password = _text(creds.get("username")), _text(creds.get("password"))
        if username and password:
            return username, password
        return _text(creds.get("api_key")), _text(creds.get("api_secret"))
    if v == "opnsense":
        return _text(creds.get("api_key")), _text(creds.get("api_secret"))
    return _text(creds.get("username")), _text(creds.get("password"))


def pfsense_credential_problem(
    *,
    api_key: str | None,
    api_secret: str | None,
    username: str | None,
    password: str | None,
) -> str | None:
    """Why a NEW pfSense credential set is unusable, or ``None`` when it is fine.

    Exactly one of: an API key alone, or a username and a password.
    """
    key, secret, user, pw = (
        bool(value and value.strip()) for value in (api_key, api_secret, username, password)
    )
    if secret:
        return f"{PFSENSE_CREDENTIALS_HINT}; an API secret is not used"
    if key and (user or pw):
        return f"{PFSENSE_CREDENTIALS_HINT}, not both"
    if key:
        return None
    if user and pw:
        return None
    if user or pw:
        return "a pfSense local user needs both a username and a password"
    return PFSENSE_CREDENTIALS_HINT


def stored_credentials(
    vendor: Any,
    *,
    api_key: str | None = None,
    api_secret: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, str]:
    """The credentials dict to encrypt for a new gateway."""
    v = _vendor(vendor)
    if v == "pfsense":
        if username and password:
            return {"username": username, "password": password}
        creds = {"api_key": api_key or ""}
        if api_secret:
            # Only reachable from internal callers: the API refuses a secret
            # for pfSense. Kept so such a pair behaves as it always did.
            creds["api_secret"] = api_secret
        return creds
    if v == "opnsense":
        return {"api_key": api_key or "", "api_secret": api_secret or ""}
    return {"username": username or "", "password": password or ""}


def _secret_keys(v: str) -> tuple[str, ...]:
    """The stored credential keys that are secrets. An OPNsense API key names its
    secret, as a username does; a pfSense API key is the secret itself."""
    if v == "opnsense":
        return ("api_secret",)
    if v == "pfsense":
        return ("api_key", "api_secret", "password")
    return ("password",)


def brings_the_first_secret(
    vendor: Any, creds: Mapping[str, Any], fields: Mapping[str, Any]
) -> bool:
    """Whether ``fields`` give a gateway with these credentials its first secret: until
    then there was none that could be sent to its host."""
    keys = _secret_keys(_vendor(vendor))
    return any(fields.get(k) for k in keys) and not any(creds.get(k) for k in keys)


def secret_in_use(vendor: Any, creds: Mapping[str, Any]) -> str:
    """The key of the secret a gateway with these credentials signs in with."""
    v = _vendor(vendor)
    if v == "opnsense":
        return "api_secret"
    if v == "pfsense":
        if _text(creds.get("username")) and _text(creds.get("password")):
            return "password"
        return "api_key"
    return "password"


def held_to_their_address(
    vendor: Any,
    current: Mapping[str, Any],
    merged: dict[str, Any],
    fields: Mapping[str, Any],
) -> dict[str, Any]:
    """S4 for gateways: the credentials a move to another address may keep. A stored
    secret is never sent to a new address: the move needs the secret it signs in with
    again in the same request (``MoveNeedsSecret`` names it), and any other stored
    secret the request does not replace is dropped. A gateway with no stored secret
    moves freely."""
    keys = _secret_keys(_vendor(vendor))
    if not any(_text(current.get(k)) for k in keys):
        return merged
    need = secret_in_use(vendor, merged)
    if not _text(fields.get(need)):
        raise MoveNeedsSecret(need)
    return {
        k: ("" if k in keys and k != need and not _text(fields.get(k)) else value)
        for k, value in merged.items()
    }


class MoveNeedsSecret(Exception):
    """A gateway moved to another address without its secret."""

    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def merged_credentials(
    vendor: Any, current: Mapping[str, Any] | None, fields: Mapping[str, Any]
) -> dict[str, Any]:
    """The stored credentials after a partial update.

    Fields that are absent or ``None`` keep their stored value. For pfSense a
    new API key replaces a stored user and a new username + password replace a
    stored key (the two sets never coexist, otherwise the stale one would win
    or linger); a new password alone rotates the stored user's password.
    Raises ``ValueError`` for a set pfSense cannot use.
    """
    creds = dict(current or {})
    v = _vendor(vendor)
    if v != "pfsense":
        names = ("api_key", "api_secret") if v == "opnsense" else ("username", "password")
        for name in names:
            if fields.get(name) is not None:
                creds[name] = fields[name]
        return creds

    key, secret = _text(fields.get("api_key")), _text(fields.get("api_secret"))
    user, pw = _text(fields.get("username")), _text(fields.get("password"))
    if secret:
        raise ValueError(f"{PFSENSE_CREDENTIALS_HINT}; an API secret is not used")
    if key and (user or pw):
        raise ValueError(f"{PFSENSE_CREDENTIALS_HINT}, not both")
    if key:
        return {"api_key": key}
    if user or pw:
        stored_user = _text(creds.get("username"))
        stored_pw = _text(creds.get("password"))
        has_user = bool(stored_user and stored_pw)
        user = user or (stored_user if has_user else "")
        pw = pw or (stored_pw if has_user else "")
        if not (user and pw):
            raise ValueError("a pfSense local user needs both a username and a password")
        return {"username": user, "password": pw}
    return creds
