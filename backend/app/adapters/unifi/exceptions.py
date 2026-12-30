# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — UniFi adapter exceptions.

A thin per-vendor layer on top of :mod:`app.adapters.exceptions` so the
write-gate refusal carries a vendor-specific marker class. The
``AdapterReadOnlyError`` follows the reference contract shared
with Omada / Proxmox / OPNsense / pfSense / MikroTik / Hikvision.
"""

from __future__ import annotations

import re

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterRateLimitError,
    CapabilityNotSupportedError,
)
from app.adapters.exceptions import (
    AdapterReadOnlyError as _BaseAdapterReadOnlyError,
)


class AdapterReadOnlyError(_BaseAdapterReadOnlyError):
    """Raised when a write is refused because ``ADAPTER_READ_ONLY=true``.

    Per the reference dual-gate contract: every destructive
    method on :class:`UniFiAdapter` refuses to execute unless the
    operator (a) clears the global ``ADAPTER_READ_ONLY`` flag in
    settings **and** (b) the caller passes ``force=True``.
    """

    pass


class UniFiAuthError(AdapterAuthenticationError):
    """Raised when the UniFi controller rejects credentials or session."""

    pass


class UniFiAPIError(AdapterError):
    """Raised when a UniFi REST call returns an error response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        meta_rc: str | None = None,
        meta_msg: str | None = None,
    ) -> None:
        super().__init__(message, adapter_id="unifi")
        self.status_code = status_code
        self.meta_rc = meta_rc
        self.meta_msg = meta_msg

    @property
    def refusal_words(self) -> str | None:
        """Why the console said no, for the page: its error code, never its free text, which
        may repeat a value that was sent (E1631)."""
        for said in (self.meta_msg, self.meta_rc):
            if said and re.fullmatch(r"api\.err\.[A-Za-z0-9]{1,60}", said):
                if said == "api.err.InvalidObject":  # Network 11, of a kind it no longer has
                    return f"this version of UniFi Network does not take it: {said}"
                return f"the console's answer: {said}"
        return None


class UniFiNotOfferedError(UniFiAPIError, CapabilityNotSupportedError):
    """HTTP 501: this console has the path and does not offer the function (Network 11.1.61
    to a new traffic rule). Nothing was done, so it is no write whose outcome is open."""

    refusal_words = "this version of UniFi Network does not offer it; nothing was changed"


class UniFiRateLimitError(UniFiAPIError, AdapterRateLimitError):
    """The console took a login as one too many (HTTP 429), or FreeSDN still waits after
    such an answer. It says nothing about the credentials, so it is no
    :class:`UniFiAuthError` (E1535). ``retry_after``: the seconds the console asked for."""

    def __init__(self, message: str, *, retry_after: float | None = None) -> None:
        super().__init__(message, status_code=429)
        self.retry_after = retry_after

    @property
    def refusal_words(self) -> str | None:
        """The fixed sentence, for the page: a write held back by it showed only this
        class's name (E1692)."""
        from app.core.login_backoff import login_limit_words_in

        return login_limit_words_in(self)


class UniFiInputError(AdapterError):
    """Raised before anything is sent when a site name, id, MAC or value given by the
    caller is not one UniFi takes: the caller's mistake, answered 400."""

    status_code = 400

    def __init__(self, message: str) -> None:
        super().__init__(message, adapter_id="unifi")


class UniFiConnectionError(AdapterConnectionError):
    """Raised when the UniFi controller is unreachable / breaker is OPEN."""

    pass


__all__ = [
    "AdapterReadOnlyError",
    "UniFiAuthError",
    "UniFiAPIError",
    "UniFiConnectionError",
    "UniFiInputError",
    "UniFiRateLimitError",
]


class UniFiUnsettledWriteError(UniFiAPIError, AdapterOutcomeUnknownError):
    """A write answered with a server error (a 5xx) or a body that could not be
    read: it may have been made."""


class UniFiUnsettledAuthError(UniFiAuthError, AdapterOutcomeUnknownError):
    """A write answered 401 or 403: the session was renewed, and the write is not
    sent again because the first one may have been made."""
