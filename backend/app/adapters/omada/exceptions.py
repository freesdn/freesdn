# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Omada adapter exceptions.
"""

from __future__ import annotations

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterRateLimitError,
    AdapterReadOnlyError,
    AdapterTimeoutError,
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


class OmadaApiError(OmadaError):
    """Omada returned a non-success API response."""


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


class OmadaInvalidRequestError(OmadaApiError):
    """errorCode -1001 "Invalid request parameters.": the request shape was refused.

    Raised for a read the controller wants in another form (for example a list
    endpoint called without paging parameters), so endpoint fallbacks that catch
    ``OmadaApiError`` move on to the next form. It never means the session expired.
    """


class OmadaUnsupportedEndpointError(OmadaApiError):
    """This controller firmware does not serve the endpoint (-1600 or HTTP 404)."""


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


class OmadaNotFoundError(DeviceNotFoundError):
    """Requested Omada resource was not found."""


class OmadaRateLimitError(AdapterRateLimitError):
    """Local or remote Omada rate limit exceeded."""


class OmadaTimeoutError(AdapterTimeoutError):
    """Omada request timed out."""


class OmadaDeviceOfflineError(DeviceOfflineError):
    """Target Omada device is offline for requested operation."""


class OmadaUnsupportedVersionError(OmadaError):
    """Controller version is below supported minimum."""
