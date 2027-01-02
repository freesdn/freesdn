# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Omada adapter exceptions.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterOutOfTimeError,
    AdapterPartialListError,
    AdapterPartlyDoneError,
    AdapterRateLimitError,
    AdapterReadOnlyError,
    AdapterRefusedError,
    AdapterTimeoutError,
    CapabilityNotSupportedError,
    ConfigurationError,
    DeviceNotFoundError,
    DeviceOfflineError,
)


class OmadaError(AdapterError):
    """Base exception for Omada errors."""

    def __init__(
        self,
        message: str,
        *,
        error_code: int | None = None,
        adapter_id: str | None = "omada",
    ):
        super().__init__(message, adapter_id=adapter_id)
        self.omada_error_code = error_code


class OmadaConnectionError(AdapterConnectionError):
    """Omada controller is unreachable or unstable."""


class OmadaAuthError(AdapterAuthenticationError):
    """Omada authentication failed."""


class OmadaSessionExpiredError(OmadaAuthError):
    """Omada session is expired and requires re-authentication."""


#: What an error of FreeSDN's own says of a change: it was not sent, or the controller
#: answered "Success" and did not do it.
_OWN_WORDS = (
    "othing was sent",
    "othing was changed",
    "did not keep",
    "still holds it",
    "but holds n",
)


#: What an error code says, where the number tells nobody what to change. -30105 is "Invalid
#: password.", for an SNMP community too; the rule is the one of 6.3's own page (E1817).
_ANSWERS = {
    -1001: "it does not take the values that were sent, ",
    -30105: "it does not take this password or community (one for SNMP needs at least 10 "
    "characters, with letters, numbers and symbols, and no character twice in a row), ",
}


class OmadaApiError(OmadaError):
    """Omada returned a non-success API response."""

    @property
    def refusal_words(self) -> str | None:
        """Why a staged change failed, for the page: FreeSDN's own text, or of the
        controller's answer its error code, never its words, which may repeat a value that
        was sent. "OmadaApiError" told nobody that a rule needs its WAN port (E1638)."""
        code = self.omada_error_code
        if code is not None:
            return f"the controller's answer: {_ANSWERS.get(code, '')}error {code}"
        said = str(self)
        return said if any(words in said for words in _OWN_WORDS) else None


class OmadaSaidNoError(OmadaApiError):
    """A write answered with an error number FreeSDN does not know, and with one of the
    controller's fixed sentences that say that nothing was done (``said_no``, E1729)."""

    @property
    def no_such_item(self) -> bool:
        """It has no such client or device: a staged change of it is a 404."""
        return "does not exist" in str(self)

    @property
    def refusal_words(self) -> str:
        """The controller's own sentence. It is one of a fixed few, so no value that was
        sent can be in it."""
        return f"the controller's answer: {self}"


class OmadaReadOnlyError(OmadaApiError, AdapterReadOnlyError):
    """The client's gate refused a write in read-only mode; nothing was sent.

    Also the canonical AdapterReadOnlyError, so a refusal is read-only mode's (403)
    wherever it surfaces, not a controller failure (502): an AP locate answered 502.
    """


class OmadaUnsettledConnectionError(OmadaConnectionError, AdapterOutcomeUnknownError):
    """A write the controller's gateway answered 502, 503 or 504: it may have been made."""


class OmadaUnsettledWriteError(OmadaApiError, AdapterOutcomeUnknownError):
    """A write answered with a server error, or with a body or envelope that could
    not be read: it may have been made."""


class OmadaNotKeptError(OmadaApiError):
    """A write answered "Success" that the read after it does not show. The text is
    FreeSDN's own, for the operator."""


class OmadaNotReadBackError(OmadaNotKeptError, OmadaUnsettledWriteError):
    """A write answered "Success" that could not be read back."""


class OmadaRefusedError(OmadaApiError, AdapterRefusedError):
    """FreeSDN refused a change before sending it, from what the controller reported."""


class OmadaPortUnknownError(OmadaUnsettledWriteError):
    """What became of a switch port is not known, or only a part of its change was made. The
    text is FreeSDN's own, none of the controller's."""


class OmadaPortBounceError(OmadaApiError, AdapterPartlyDoneError):
    """A switch port that was to go off and on again, and did not do both, as far as is
    known. ``left_off``: it is off now, or may be. The text is FreeSDN's own."""

    def __init__(self, message: str, *, left_off: bool) -> None:
        super().__init__(message)
        self.left_off = left_off


class OmadaSiteNotNamedError(OmadaRefusedError):
    """A change in one of a controller's several sites, and nobody said in which."""

    #: Of an adoption, where the site of the device in FreeSDN does not tell.
    SEVERAL_LIST_IT = (
        "Several sites of this controller list this device, and FreeSDN cannot tell into which "
        "of them it is to be adopted; nothing was sent. Adopt it on the controller itself, in "
        "the site you want, or map exactly one of its sites to the FreeSDN site that the device "
        "is in (PUT /api/v1/controllers/<id>/site-mappings), and try again"
    )
    #: Of an adoption that a rule or a pre-registration without a site started.
    NOBODY_CHOSE = (
        "Several sites of this controller list this device, and nobody said into which of them "
        "it is to be adopted; nothing was sent. Adopt it by hand from its page, into the site "
        "that is shown there, or give the auto-adoption rule a site and retry the job"
    )

    def __init__(self, message: str | None = None) -> None:
        super().__init__(
            message
            or "This controller has several sites and FreeSDN cannot tell which of them to use; "
            "nothing was sent. Make the change on the controller itself, in the site you want, "
            "or map exactly one of its sites to the FreeSDN site that the device, or for a "
            "setting the controller, is in (PUT /api/v1/controllers/<id>/site-mappings), and "
            "try again"
        )


class OmadaNotSentError(OmadaApiError):
    """A part of a change that was not sent, because the controller stopped answering or
    the time was over before its turn."""


class OmadaPartialListError(OmadaApiError, AdapterPartialListError):
    """The SSIDs of some WLAN groups could not be read; ``rows`` are those of the others."""

    def __init__(
        self,
        message: str,
        rows: list[dict[str, Any]],
        *,
        not_served: Iterable[str] = (),
        read_failed: bool = True,
    ) -> None:
        super().__init__(message)
        self.rows = rows
        self.not_served = tuple(not_served)
        self.read_failed = read_failed


class OmadaInvalidRequestError(OmadaApiError):
    """errorCode -1001 "Invalid request parameters.": the request shape was refused.

    Raised for a read the controller wants in another form (for example a list
    endpoint called without paging parameters), so endpoint fallbacks that catch
    ``OmadaApiError`` move on to the next form. It never means the session expired.
    """


class OmadaUnsupportedEndpointError(OmadaApiError, CapabilityNotSupportedError):
    """This controller firmware does not serve the endpoint (-1600 or HTTP 404).

    Raised past the adapter it is answered 501, as another vendor's missing function is: as
    a plain adapter error the pages read its 502 as "controller unreachable" (E1166)."""

    refusal_words = "this Omada controller does not offer this function; nothing was changed"


class OmadaNotSetUpError(OmadaError, AdapterRefusedError, ValueError):
    """What FreeSDN holds of this controller is not enough to connect to it: nothing was
    sent. As a plain ``ValueError`` every live page of such a controller answered 500
    (E854). The setup wizard still takes it for one, and shows its text."""


class OmadaPageAnswerError(OmadaApiError):
    """A read answered with the controller's web page, HTTP 200, while the controller said
    that the session is logged in: some versions answer a path they do not have so. Not an
    ``OmadaUnsupportedEndpointError``, which a caller may remember for the controller."""


class OmadaProOnlyError(OmadaUnsupportedEndpointError):
    """The controller knows the endpoint but serves it on Omada Pro only (-44119).

    No older form is tried after it: 5.15 answers OUI profiles so, and answered the older
    path with "General error.", which said nothing and was retried.
    """

    refusal_words = "this controller offers this function on Omada Pro only; nothing was changed"


class OmadaSiteSectionMissing(OmadaUnsupportedEndpointError):
    """One site's settings answered without a section 6.3 keeps there.

    The older form is tried for this read, as for a firmware without the section, but
    the absence is not remembered for the controller: the firmware may hold it at its
    other sites, which a controller-wide mark would have sent to the older path too.
    """


class OmadaValidationError(ConfigurationError):
    """Omada rejected request validation."""


class OmadaAuthorizationError(OmadaError):
    """User is authenticated but lacks permissions."""

    refusal_words = "the account FreeSDN uses on this controller may not do this"


class OmadaNotFoundError(DeviceNotFoundError):
    """Requested Omada resource was not found."""

    #: Said of a staged change only when none of its writes was taken (E1729).
    refusal_words = "this controller has no such entry; nothing was changed"


class OmadaRateLimitError(AdapterRateLimitError):
    """Local or remote Omada rate limit exceeded."""


class OmadaTimeoutError(AdapterTimeoutError):
    """Omada request timed out."""


class OmadaOwnTimeoutError(OmadaTimeoutError, AdapterOutOfTimeError):
    """A request was cut by FreeSDN's own time limit."""


class OmadaLoginCutShortError(AdapterConnectionError, AdapterOutOfTimeError):
    """A login was cut by FreeSDN's own time limit."""


class OmadaDeviceOfflineError(DeviceOfflineError):
    """Target Omada device is offline for requested operation."""


class OmadaUnsupportedVersionError(OmadaError):
    """Controller version is below supported minimum."""
