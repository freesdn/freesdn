# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - FreePBX Adapter Exceptions
=========================================
"""

from __future__ import annotations

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterTimeoutError,
)


class FreePBXError(AdapterError):
    """Base exception for FreePBX adapter errors."""

    def __init__(
        self,
        message: str,
        *,
        adapter_id: str | None = "freepbx",
    ):
        super().__init__(message, adapter_id=adapter_id)


class FreePBXConnectionError(FreePBXError, AdapterConnectionError):
    """FreePBX/Asterisk server is unreachable.

    Inherits from ``FreePBXError`` so that adapter-level ``except FreePBXError``
    handlers catch it, *and* from ``AdapterConnectionError`` so middleware still
    maps it to HTTP 502 (upstream connection failure). The MRO is consistent
    because both bases descend from ``AdapterError``.
    """

    pass


class FreePBXAuthError(FreePBXError, AdapterAuthenticationError):
    """FreePBX authentication failed.

    Inherits from ``FreePBXError`` so adapter-level ``except FreePBXError``
    handlers catch it, *and* from ``AdapterAuthenticationError`` so middleware
    still maps it to HTTP 401. The MRO is consistent because both bases descend
    from ``AdapterError``.
    """

    pass


class FreePBXApiError(FreePBXError):
    """FreePBX REST API returned an error."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        adapter_id: str | None = "freepbx",
    ):
        super().__init__(message, adapter_id=adapter_id)
        self.status_code = status_code


#: ``AdapterResult.error_code`` of a change after which the extension has no user, one after
#: which FreeSDN could not read whether it has, and one that left the extension as it was.
EXTENSION_USER_LOST = "extension_user_lost"
EXTENSION_USER_NOT_READ = "extension_user_not_read"
EXTENSION_NOT_CHANGED = "extension_not_changed"


class FreePBXUnsettledWriteError(FreePBXApiError, AdapterOutcomeUnknownError):
    """A mutation the PBX answered with a server error, a redirect or a body that is
    not JSON: it may have been made (SORT E80)."""

    error_code: str | None = None
    #: What somebody has to know, look at or set by hand, in FreeSDN's own words, and apart
    #: from it what failed. A reply hides the PBX's words whole when they may hold a
    #: credential: joined, the list was hidden with them (E587).
    by_hand = ""
    failure = ""
    #: FreePBX may reset the extension's settings after FreeSDN put them back.
    may_reset = False


class FreePBXMayStillChangeError(FreePBXUnsettledWriteError):
    """The answer to a change was lost, and FreePBX may be at it still (E587)."""

    may_reset = True


class FreePBXUserLostError(FreePBXUnsettledWriteError):
    """FreePBX removed an extension's user and did not write it again (E587)."""

    error_code = EXTENSION_USER_LOST


class FreePBXUserNotReadError(FreePBXUnsettledWriteError):
    """A change was sent and the extension could not be read after it: FreePBX may have
    removed its user (E587)."""

    error_code = EXTENSION_USER_NOT_READ


class FreePBXNotChangedError(FreePBXApiError):
    """FreePBX removed an extension's user, and FreeSDN wrote it again as it was (E587)."""

    error_code = EXTENSION_NOT_CHANGED


#: Set on the ``CancelledError`` of a change that is stopped while its extension has no user.
USER_LOST_MARK = "_freepbx_user_lost"


class FreePBXRefusedChangeError(FreePBXApiError):
    """A change FreeSDN refused itself, before it sent anything: it cannot be made as it was
    asked (``INVALID_CONFIG``), what it names is not on the PBX (``NOT_FOUND``), or the PBX
    is not in a state for it (``CONFLICT``)."""

    def __init__(self, message: str, *, error_code: str = "INVALID_CONFIG"):
        super().__init__(message)
        self.error_code = error_code


# ─── AMI-specific exceptions ────────────────────────────────────────────────


class AMIConnectionError(FreePBXConnectionError):
    """Cannot connect to Asterisk Manager Interface (TCP:5038)."""

    pass


class AMIAuthError(FreePBXAuthError):
    """AMI authentication failed (bad username/secret)."""

    pass


class AMITimeoutError(AdapterTimeoutError):
    """AMI action timed out waiting for response."""

    pass


class AMIProtocolError(FreePBXError):
    """Unexpected AMI protocol message."""

    pass


# ─── ARI-specific exceptions ────────────────────────────────────────────────


class ARIConnectionError(FreePBXConnectionError):
    """Cannot connect to Asterisk REST Interface (HTTP:8088)."""

    pass


class ARIAuthError(FreePBXAuthError):
    """ARI authentication failed."""

    pass


class ARIWebSocketError(FreePBXConnectionError):
    """ARI WebSocket connection error."""

    pass
