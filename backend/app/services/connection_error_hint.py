# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the operator is told when a controller cannot be connected: fixed sentences only.

The controller pages and the setup wizard say the same. The wizard named the server's log
for every failure, a mistyped password too (E1787).
"""

import logging

import httpx

from app.core.controller_diagnostics import CONNECTION_FAILED
from app.core.login_backoff import login_limit_words_in
from app.core.tls_errors import tls_verify_failure

logger = logging.getLogger(__name__)


def _refused_login(exc: BaseException) -> BaseException | None:
    """The device's own refusal of the login behind ``exc``, however an adapter words it.

    Proxmox and others raise a connection error with the refusal as its cause: a wrong
    password was told as a host that does not answer (E1787)."""
    from app.adapters.exceptions import AdapterAuthenticationError

    seen: BaseException | None = exc
    for _ in range(6):
        if seen is None:
            return None
        if isinstance(seen, AdapterAuthenticationError):
            return seen
        if getattr(seen, "status_code", None) in (401, 403):
            return seen
        seen = seen.__cause__
    return None


def connection_error_hint(exc: Exception, mode: str | None = "local") -> str:
    """Return an actionable error message based on the exception type."""
    from app.adapters.exceptions import (
        AdapterConnectionError,
        AdapterTimeoutError,
    )
    from app.adapters.proxmox.client import ProxmoxApiError

    # First of all: a client may word a refused certificate as any of the errors below.
    certificate = tls_verify_failure(exc)
    if certificate:
        return f"{CONNECTION_FAILED}. {certificate}"
    if limited := login_limit_words_in(exc):
        return f"{CONNECTION_FAILED}. {limited}"
    refused = _refused_login(exc)
    if isinstance(refused, ProxmoxApiError):
        exc = refused
    elif refused is not None:
        if mode == "cloud":
            return (
                "Authentication failed with the cloud API. "
                "Verify your Client ID, Client Secret, and Omada Controller ID are correct."
            )
        return (
            "Authentication failed. "
            "Verify your username and password are correct and the account has admin privileges."
        )
    no_answer = isinstance(exc, ProxmoxApiError) and isinstance(exc.__cause__, httpx.TransportError)
    if no_answer or isinstance(exc, AdapterConnectionError):
        if mode == "cloud":
            return (
                "Cannot reach the cloud endpoint. "
                "Check the cloud region and ensure outbound HTTPS (port 443) is not blocked."
            )
        return (
            "Cannot reach the controller. "
            "Verify the host address, port, network access and "
            "the trusted TLS certificate configuration."
        )
    if isinstance(exc, AdapterTimeoutError):
        return "Connection timed out. The controller may be overloaded or unreachable."

    # Proxmox-specific errors
    if isinstance(exc, ProxmoxApiError):
        status_code = getattr(exc, "status_code", None)
        if status_code == 401:
            return (
                "Proxmox authentication failed. "
                "If using API Token, verify the Token ID (user@realm!token-name) and Token Secret. "
                "If using username/password, check credentials and realm (pam/pve)."
            )
        if status_code == 403:
            return (
                "Proxmox access denied. "
                "The user or API token lacks the required privileges. "
                "Ensure PVEAuditor or higher role is assigned."
            )
        if type(status_code) is int and 100 <= status_code <= 599:
            return f"Proxmox API request failed (HTTP {status_code})."
        return "Proxmox API request failed."

    logger.error("Unexpected controller error")
    return "An unexpected error occurred. Check server logs for details."
