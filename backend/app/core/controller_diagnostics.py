# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Fixed public controller diagnostics; never infer safety from redaction patterns."""

import re
from datetime import datetime

from app.core.login_backoff import login_limit_words_in
from app.core.tls_errors import tls_words_in

CONTROLLER_ERROR = "Controller operation failed. Check connectivity, credentials and configuration."
CONNECTION_FAILED = "Connection failed"
CONNECTION_SUCCEEDED = "Connection successful"
#: Said of a controller whose devices were read and nothing else (E1453).
DETAILS_NOT_READ = (
    "The devices were read, but not their ports, networks, Wi-Fi and clients. "
    "The next sync asks again."
)
#: Said of a Grandstream controller: FreeSDN talks to each phone by itself, under VoIP, so
#: nothing is ever contacted through such an entry (E1790).
NOTHING_CONTACTED = "Nothing was contacted. Phones are added under VoIP, not as a controller."

_SAFE_ERRORS = frozenset(
    {
        CONTROLLER_ERROR,
        CONNECTION_FAILED,
        DETAILS_NOT_READ,
        NOTHING_CONTACTED,
        "Connection test failed",
        "Discovery failed; verify controller connectivity and configuration.",
        "Previous discovery failure",
        "Authentication failed with the cloud API. "
        "Verify your Client ID, Client Secret, and Omada Controller ID are correct.",
        "Authentication failed. "
        "Verify your username and password are correct and the account has admin privileges.",
        "Cannot reach the cloud endpoint. "
        "Check the cloud region and ensure outbound HTTPS (port 443) is not blocked.",
        "Cannot reach the controller. "
        "Verify the host address, port, network access and the trusted TLS certificate configuration.",
        "Connection timed out. The controller may be overloaded or unreachable.",
        "Proxmox authentication failed. "
        "If using API Token, verify the Token ID (user@realm!token-name) and Token Secret. "
        "If using username/password, check credentials and realm (pam/pve).",
        "Proxmox access denied. "
        "The user or API token lacks the required privileges. "
        "Ensure PVEAuditor or higher role is assigned.",
        "Proxmox API request failed.",
        "An unexpected error occurred. Check server logs for details.",
    }
)


def public_controller_error(value: object) -> str | None:
    """Preserve fixed local categories, not arbitrary historical/provider text."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        if value in _SAFE_ERRORS:
            return value
        if re.fullmatch(r"Proxmox API request failed \(HTTP [1-5][0-9]{2}\)\.", value):
            return value
        # A certificate that was not accepted (E88), or a console that takes no more
        # logins for now (E1535): its fixed sentence, nothing else of the text.
        words = tls_words_in(value) or login_limit_words_in(value)
        if words:
            return f"{CONNECTION_FAILED}. {words}"
    return CONTROLLER_ERROR


def public_controller_history(value: object) -> list[dict[str, str]]:
    """Copy at most ten valid timestamp/error projections without mutating storage."""
    if not isinstance(value, list):
        return []
    result = []
    for item in value[:10]:
        if not isinstance(item, dict):
            continue
        stamp = item.get("timestamp")
        if not isinstance(stamp, str) or len(stamp) > 40:
            continue
        try:
            timestamp = datetime.fromisoformat(stamp).isoformat()
        except ValueError:
            continue
        result.append(
            {
                "timestamp": timestamp,
                "error": public_controller_error(item.get("error")) or CONTROLLER_ERROR,
            }
        )
    return result
