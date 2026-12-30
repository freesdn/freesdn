# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Adapter Exceptions
================================

Custom exceptions for adapter operations.
"""

import contextlib
from typing import Any, Literal

#: The parameters, in the query or the body of a request, that answer a 409 of type
#: ``confirmation_required``. The page sends the one the answer names.
ConfirmWith = Literal["confirmed", "confirm_cut_off", "confirm_public_host"]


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


class AdapterPartialListError(AdapterError):
    """Part of a list could not be read. ``rows`` is the part that was.

    A caller that shows or stores what there is may use ``rows``; one that takes a missing
    row for a removed one must not.

    ``not_served`` names the parts this controller has no list of at all. That can be so for
    good, so ``read_failed`` is False when nothing else is missing: the controller is well,
    and a caller reports no failure for it.
    """

    rows: list[dict[str, Any]]
    not_served: tuple[str, ...] = ()
    read_failed: bool = True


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


class AdapterKnownOutcomeError(AdapterError):
    """A write that failed after the device took part of it, where FreeSDN knows what the
    device runs now (OPNsense's lockout guard loaded the previous rules again). The
    message says it, names no secret, and is what the operator needs next: the staging
    chokepoint keeps it as the change's reason, where any other failure after part of a
    write was taken reads as an unknown outcome."""


class AdapterPartlyDoneError(AdapterOutcomeUnknownError):
    """Parts of a write were made, or may have been, and others were not. The message says
    which and why, and a staged change keeps it as its failure reason."""


#: Set (``True``) on an exception after which a staged write's outcome is unknown,
#: whatever its class (a read timeout once the write was sent): the API answers it as
#: one (SORT row 109).
_OUTCOME_UNKNOWN_MARK = "freesdn_outcome_unknown"


def mark_outcome_unknown(exc: BaseException) -> None:
    """Mark ``exc`` as leaving the write's outcome unknown (see ``leaves_outcome_unknown``)."""
    with contextlib.suppress(AttributeError, TypeError):
        setattr(exc, _OUTCOME_UNKNOWN_MARK, True)


def outcome_is_known(exc: BaseException) -> bool:
    """Whether ``exc``, or an error it wraps, says what became of the write
    (:class:`AdapterKnownOutcomeError`) and none around that one leaves it unknown. The
    errors behind it do not count: the guard that looked afterwards knows more than the
    request that timed out."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if (
            isinstance(current, AdapterOutcomeUnknownError)
            or getattr(current, _OUTCOME_UNKNOWN_MARK, False) is True
        ):
            return False
        if isinstance(current, AdapterKnownOutcomeError):
            return True
        current = current.__cause__ or current.__context__
    return False


def outcome_unknown_cause(exc: BaseException) -> BaseException | None:
    """The error in ``exc``'s chain (``exc``, then its causes and contexts) after which
    a write's outcome is unknown, or None.

    A caller that answers such an error with one of its own (``raise HTTPException(502,
    "Failed to ...")`` in its ``except``) keeps it in the chain, and the API still
    answers the write as unknown (12-18 recheck of row 109). A context hidden with
    ``from None`` counts too: hiding its text does not settle the write. None as well
    for an error that says what became of it (:func:`outcome_is_known`)."""
    if outcome_is_known(exc):
        return None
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

    ``confirm_with``: the request's parameter that answers this question, which the
    answer names beside the type. None where no single one does.
    """

    def __init__(
        self,
        message: str,
        adapter_id: str | None = None,
        *,
        confirm_with: ConfirmWith | None = None,
    ):
        super().__init__(message, adapter_id)
        self.confirm_with = confirm_with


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


class AdapterOutOfTimeError(AdapterError):
    """The time FreeSDN gives a page request or a task for its device work was over
    (``io_policy.time_limit``). That says nothing about the device: it may be well, and only
    its turn came late."""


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

    @property
    def refusal_words(self) -> str | None:
        """What a staged change that ends in it says: an adapter raises it before it sends
        anything, with a sentence of its own, and the page showed the class's name (E1723)."""
        return str(self) or None


def connection_test_code(exc: BaseException) -> str | None:
    """The code of a connection test that ended in ``exc``: a page says "check credentials"
    or "check host and port" by it, and without one only that the test failed (E1724)."""
    if isinstance(exc, AdapterAuthenticationError):
        return "AUTH_FAILED"
    if isinstance(exc, AdapterTimeoutError):
        return "TIMEOUT"
    return "CONN_FAILED" if isinstance(exc, AdapterConnectionError) else None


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
