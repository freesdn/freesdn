# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Adapter Exceptions
================================

Custom exceptions for adapter operations.
"""

import contextlib


class AdapterError(Exception):
    """Base exception for all adapter errors."""

    def __init__(self, message: str, adapter_id: str | None = None):
        self.message = message
        self.adapter_id = adapter_id
        super().__init__(self.message)


class FootageNotYetRecordedError(AdapterError):
    """A recorded window starts at a time the recorder's own clock has not reached.

    A recorder labels its footage with its own clock and refuses a window that starts
    after that clock's now; with a slow clock, the latest minutes of real time are not
    there yet. The message says what the recorder's clock reads (it holds no login).
    """


class AdapterReadOnlyError(AdapterError):
    """Raised when a write is refused because ``ADAPTER_READ_ONLY`` is engaged.

    A POLICY refusal, not an upstream failure: the write was blocked before it
    ever reached the device. The app-level handler maps this to HTTP 403 (with
    the "set ADAPTER_READ_ONLY=false + force=true" guidance) instead of letting
    it surface as an opaque 500/502.
    """

    pass


class AdapterOutcomeUnknownError(AdapterError):
    """A dispatched write may have taken effect, but its outcome is unverified.

    This includes lost write acknowledgements and failed readback. Even a
    connection failure during readback does not prove the earlier write failed. Staging must retain the change for reconciliation, never replay it.
    """


#: Set (``True``) on an exception after which a staged write's outcome is unknown,
#: whatever its class (a read timeout once the write was sent): the API answers it as
#: one (SORT row 109).
_OUTCOME_UNKNOWN_MARK = "freesdn_outcome_unknown"


def mark_outcome_unknown(exc: BaseException) -> None:
    """Mark ``exc`` as leaving the write's outcome unknown (see ``leaves_outcome_unknown``)."""
    with contextlib.suppress(AttributeError, TypeError):
        setattr(exc, _OUTCOME_UNKNOWN_MARK, True)


def outcome_unknown_cause(exc: BaseException) -> BaseException | None:
    """The error in ``exc``'s chain (``exc``, then its causes and contexts) after which
    a write's outcome is unknown, or None.

    A caller that answers such an error with one of its own (``raise HTTPException(502,
    "Failed to ...")`` in its ``except``) keeps it in the chain, and the API still
    answers the write as unknown (12-18 recheck of row 109). A context hidden with
    ``from None`` counts too: hiding its text does not settle the write."""
    seen: set[int] = set()
    todo: list[BaseException] = [exc]
    while todo:
        current = todo.pop(0)
        if id(current) in seen:
            continue
        seen.add(id(current))
        if (
            isinstance(current, AdapterOutcomeUnknownError)
            or getattr(current, _OUTCOME_UNKNOWN_MARK, False) is True
        ):
            return current
        todo.extend(e for e in (current.__cause__, current.__context__) if e is not None)
    return None


def leaves_outcome_unknown(exc: BaseException) -> bool:
    """Whether the device may have made the write ``exc`` stopped: the API answers it
    502 with ``type`` ``outcome_unknown``, never as a refusal or a plain error."""
    return outcome_unknown_cause(exc) is not None


class AdapterConfirmationRequiredError(AdapterError):
    """Raised when a destructive/irreversible op needs explicit confirmation.

    A policy PRECONDITION, not a failure: the operation is permitted, but the
    caller must opt in per-action with ``confirmed=true`` (the UI shows a
    type-to-confirm dialog). The app-level handler maps this to HTTP 409 with
    ``type=confirmation_required`` so the frontend can prompt and resubmit —
    instead of the op surfacing as an opaque 500.
    """

    pass


class AdapterConnectionError(AdapterError):
    """Raised when connection to device/controller fails."""

    pass


class AdapterUnreadableWriteError(AdapterConnectionError, AdapterOutcomeUnknownError):
    """A write the device answered with something that is not its API's answer (an
    HTML page, a body that is not JSON): it may have been made. The API answers it as
    an unknown outcome (502, type outcome_unknown), and the staging chokepoint keeps it
    for reconciliation instead of recording a refusal."""


class AdapterAuthenticationError(AdapterError):
    """Raised when authentication fails."""

    pass


class AdapterRefusedError(AdapterError):
    """The device answered and refused the request, giving its reason in text
    meant for its own user (OPNsense: "Alias in use"), or FreeSDN refused it
    before sending, from what the device reported (TrueNAS: a disk already in a
    pool). Nothing was changed.

    The message is that reason and is safe to show: the API answers 409 with it
    (``status_code``; a subclass that is also an ``AdapterNotFoundError`` is a
    404) and a staged change keeps it as its failure reason, where any other
    device error keeps only its class name.
    """

    status_code: int | None = 409


class AdapterNotFoundError(AdapterError):
    """Raised when adapter for a vendor is not found."""

    pass


class AdapterTimeoutError(AdapterError):
    """Raised when operation times out."""

    def __init__(
        self,
        message: str,
        adapter_id: str | None = None,
        timeout: float | None = None,
    ):
        super().__init__(message, adapter_id)
        self.timeout = timeout


class AdapterRateLimitError(AdapterError):
    """Raised when rate limit is exceeded."""

    def __init__(
        self,
        message: str,
        adapter_id: str | None = None,
        retry_after: float | None = None,
    ):
        super().__init__(message, adapter_id)
        self.retry_after = retry_after


class CapabilityNotSupportedError(AdapterError):
    """Raised when capability is not supported by adapter."""

    def __init__(
        self,
        message: str,
        adapter_id: str | None = None,
        capability: str | None = None,
    ):
        super().__init__(message, adapter_id)
        self.capability = capability


class DeviceNotFoundError(AdapterNotFoundError):
    """Raised when device is not found.

    Inherits AdapterNotFoundError (not the bare AdapterError) so the central
    handler maps it to 404, not the 502 catch-all. OmadaNotFoundError inherits
    this class, so the fix cascades to the Omada adapter too.
    """

    def __init__(
        self,
        message: str,
        adapter_id: str | None = None,
        device_id: str | None = None,
    ):
        super().__init__(message, adapter_id)
        self.device_id = device_id


class DeviceOfflineError(AdapterError):
    """Raised when device is offline."""

    def __init__(
        self,
        message: str,
        adapter_id: str | None = None,
        device_id: str | None = None,
    ):
        super().__init__(message, adapter_id)
        self.device_id = device_id


class ConfigurationError(AdapterError):
    """Raised when configuration is invalid."""

    pass
