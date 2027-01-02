# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
AdapterResult -> HTTP bridge (Pattern 6)
========================================

Adapter methods RETURN ``AdapterResult(success=False, error_code=...)`` for
many operations instead of raising. An endpoint that returns such a result (or
``result.to_dict()``) verbatim emits **HTTP 200 with success:false** — a failed
operation (often a failed WRITE) that looks like 200 OK to the client. Others
collapse every failure to a flat 502, losing the cause.

``raise_for_adapter_result`` maps a failed result's ``error_code`` to the right
outcome:

* codes with a canonical adapter exception are re-raised as that exception, so
  the central handler in :mod:`app.core.middleware` maps them
  (read-only -> 403, not-found -> 404, timeout -> 504, rate-limit -> 429,
  confirm -> 409, connection/auth/generic -> 502);
* codes that need a status with no canonical exception raise ``HTTPException``
  directly (not-supported -> 501, validation -> 400, policy block -> 403).

Note: upstream auth failure (``AUTH_FAILED``) is **502**, not 401 — the gateway
could not authenticate to the *device*; the API client's own auth is fine, so a
401 would be misleading.

Usage::

    result = await adapter.do_thing(...)
    raise_for_adapter_result(result)   # no-op on success
    return result.data
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fastapi import HTTPException

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConfirmationRequiredError,
    AdapterConnectionError,
    AdapterError,
    AdapterNotFoundError,
    AdapterOutcomeUnknownError,
    AdapterRateLimitError,
    AdapterReadOnlyError,
    AdapterTimeoutError,
    CapabilityNotSupportedError,
)

# error_code -> canonical adapter exception (mapped to HTTP by middleware).
_CANONICAL: dict[str, type[AdapterError]] = {
    "READ_ONLY": AdapterReadOnlyError,  # 403
    "CONFIRMATION_REQUIRED": AdapterConfirmationRequiredError,  # 409
    "CONFIRM": AdapterConfirmationRequiredError,  # 409
    "NOT_FOUND": AdapterNotFoundError,  # 404
    "TIMEOUT": AdapterTimeoutError,  # 504
    "DIAGNOSTIC_TIMEOUT": AdapterTimeoutError,  # 504
    "RATE_LIMITED": AdapterRateLimitError,  # 429
    "AUTH_FAILED": AdapterAuthenticationError,  # 502 (upstream auth)
    "CONNECTION_FAILED": AdapterConnectionError,  # 502
    "CONNECTION_ERROR": AdapterConnectionError,  # 502
    "NO_SITE": AdapterConnectionError,  # 502 (controller state)
}

# error_code -> explicit HTTP status (no canonical exception exists for these).
_HTTP_STATUS: dict[str, int] = {
    "NOT_SUPPORTED": 501,
    "NOT_IMPLEMENTED": 501,
    "PROTECT_NOT_INSTALLED": 501,
    "UNSUPPORTED_VPN_TYPE": 501,
    "INVALID_VLAN_TAG": 400,
    "INVALID_ALIAS_TYPE": 400,
    "INVALID_CONFIG": 400,
    "MISSING_IDENTIFIER": 400,
    "INVALID_IDENTIFIER": 400,
    # A Fabric operation called without what it needs: its caller's mistake, where 502
    # said the other end had failed (E1682).
    "BAD_PARAMS": 422,
    "NO_TARGET": 422,
    "NOTIFY_NO_TARGET": 422,
    "CONFLICT": 409,
    "NO_PARENT_INTERFACE": 400,
    "SERVICE_NOT_ALLOWED": 403,
    "MODULE_DISABLED": 403,
    "SITE_NOT_GRANTED": 403,
}


def adapter_result_field(result: Any, name: str, default: Any = None) -> Any:
    """Read the same outcome from an AdapterResult or its serialized envelope."""
    if isinstance(result, Mapping):
        return result.get(name, default)
    return getattr(result, name, default)


def adapter_read_data(result: Any) -> Any:
    """What an adapter's read answered: its data, or the failure's own status.

    A read the vendor's adapter does not have is answered by the base adapter with
    a NOT_SUPPORTED ``AdapterResult``, where the caller expects a list or a dict:
    used as data it was a 500. Call this outside a route's ``except Exception``, so
    a 501 is not made a 502; a caller with stored data to fall back to calls it
    inside its own ``try``.
    """
    from app.adapters.base import AdapterResult

    if isinstance(result, AdapterResult):
        raise_for_adapter_result(result)
        return result.data
    return result


def controller_error(exc: BaseException) -> HTTPException:
    """What a route answers when a call to a controller raised: 502 with the adapter's
    reason, as a failed result gives it. ``raise controller_error(e) from e``: a write
    whose outcome is unknown is still answered as one (``outcome_unknown_cause``). An
    error that is no adapter's is one of FreeSDN's own: its text is for the log.

    What the vendor or this firmware does not have is a 501: a page reads a 502 as
    "controller unreachable" (E1522)."""
    from app.core.url_secrets import reply_text

    reason = reply_text(exc) if isinstance(exc, AdapterError) else ""
    if isinstance(exc, (CapabilityNotSupportedError, NotImplementedError)):
        return HTTPException(501, detail=reason or "This controller does not serve this")
    return HTTPException(502, detail=reason or "Controller error")


def controller_unread(exc: BaseException, said: str = "Controller error") -> HTTPException:
    """What a route answers that keeps the reason of a failed call to the log: 502 with
    ``said``. But 429 and its fixed words when the controller takes no more logins for now,
    which passes by itself within a minute (E1883)."""
    from app.core.login_backoff import login_limit_words_in

    if words := login_limit_words_in(exc):
        return HTTPException(429, detail=words)
    return HTTPException(502, detail=said)


def raise_for_adapter_result(result: Any, *, not_found_ok: bool = False) -> None:
    """Raise the appropriate error for a failed ``AdapterResult``; no-op on success.

    ``not_found_ok`` lets a caller treat a ``NOT_FOUND`` failure as non-fatal
    (returns instead of raising 404) — e.g. an idempotent delete.
    """
    if adapter_result_field(result, "success", True):
        return

    code = adapter_result_field(result, "error_code")
    if not isinstance(code, str):
        code = None
    detail = (
        adapter_result_field(result, "error")
        or adapter_result_field(result, "message")
        or "adapter operation failed"
    )

    if not_found_ok and code == "NOT_FOUND":
        return

    from app.adapters.base import UNSETTLED_RESULT_CODES

    if code in UNSETTLED_RESULT_CODES:
        # The device may have made it, in whole or in part: answered as such (502,
        # type outcome_unknown), not as a plain failure (SORT row 109).
        raise AdapterOutcomeUnknownError(detail)

    exc_type = _CANONICAL.get(code) if code else None
    if exc_type is not None:
        raise exc_type(detail)

    http_status = _HTTP_STATUS.get(code) if code else None
    if http_status is not None:
        raise HTTPException(status_code=http_status, detail=detail)

    # Default — *_FAILED / UNKNOWN / UNEXPECTED_ERROR / unmapped / no code:
    # an upstream/device operation failure -> 502 via the AdapterError handler.
    raise AdapterError(detail)
