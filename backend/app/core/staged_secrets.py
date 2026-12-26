# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Secrets in a staged change's payload are sealed at rest.

A staged change waits in ``core.adapter_pending_changes.payload`` until it is applied,
and stays there as history. Its payload may carry a secret the write needs: a FreePBX
extension's SIP secret (``extPassword``), a device user's password, a pre-shared key.
The API never shows them (``PendingChangeResponse`` redacts), but the row kept them in
plain text, so a database dump or backup carried them.

:class:`SealedSecretsJSONB` is the payload column's type. On the way into the database
it replaces every value under a secret-named key (the names ``redact_secrets`` masks)
with the value encrypted by the credential key, as stored device logins are; on the way
out it opens them again. Every reader of ``change.payload`` (the vendor preflights, the
appliers, the read-backs) keeps the plaintext in memory and needs no change; only the
row holds ciphertext. Values that are already protected stay as they are: Fernet
tokens (the reviewed Proxmox creation plan encrypts its root password itself), the
ledger's ``***`` and empty values.

A sealed value that cannot be opened (the encryption key changed since it was staged)
stays sealed in memory: :func:`has_unopened_secrets` finds it, and ``apply_change``
refuses such a change instead of sending the sealed text to a device as a password.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.types import TypeDecorator

from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.core.redaction import _key_is_sensitive, hidden_beside

logger = logging.getLogger(__name__)

#: A sealed string value, and a sealed non-string value (a dict, list or number under
#: a secret-named key, kept as JSON).
SEALED = "fsdn-sealed:v1:"
SEALED_JSON = "fsdn-sealed-json:v1:"
_MASK = "***"
_MAX_DEPTH = 16


def _sealable(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        return bool(value) and value != _MASK and not is_sealed(value) and not is_encrypted(value)
    return True


def is_sealed(value: Any) -> bool:
    return isinstance(value, str) and (value.startswith(SEALED) or value.startswith(SEALED_JSON))


def seal_secrets(value: Any, _depth: int = 0) -> Any:
    """A copy of ``value`` with every secret-named key's value sealed. A structure
    deeper than the walk goes is sealed whole there, secret-named or not: it was
    stored as it came, a secret in it included (security review, Low)."""
    if _depth >= _MAX_DEPTH:
        if isinstance(value, (dict, list)) and value:
            return SEALED_JSON + encrypt_credential(
                json.dumps(value, separators=(",", ":"), default=str)
            )
        return value
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        beside = hidden_beside(value)
        for key, item in value.items():
            hidden = isinstance(key, str) and (_key_is_sensitive(key) or key in beside)
            if hidden and _sealable(item):
                if isinstance(item, str):
                    out[key] = SEALED + encrypt_credential(item)
                else:
                    out[key] = SEALED_JSON + encrypt_credential(
                        json.dumps(item, separators=(",", ":"), default=str)
                    )
            else:
                out[key] = seal_secrets(item, _depth + 1)
        return out
    if isinstance(value, list):
        return [seal_secrets(item, _depth + 1) for item in value]
    return value


def _open(value: str) -> Any:
    try:
        if value.startswith(SEALED_JSON):
            return json.loads(decrypt_credential(value[len(SEALED_JSON) :]))
        return decrypt_credential(value[len(SEALED) :])
    except (ValueError, TypeError):
        # The key changed since the change was staged: keep it sealed, so the
        # apply refuses it (has_unopened_secrets) instead of using the sealed text.
        logger.warning("A sealed staged-change secret could not be opened; it stays sealed")
        return value


def open_secrets(value: Any, _depth: int = 0) -> Any:
    """A copy of ``value`` with every sealed value opened (unopenable ones kept)."""
    if _depth >= _MAX_DEPTH:
        # What seal_secrets sealed whole at this depth.
        return _open(value) if is_sealed(value) else value
    if isinstance(value, dict):
        return {key: open_secrets(item, _depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [open_secrets(item, _depth + 1) for item in value]
    if is_sealed(value):
        return _open(value)
    return value


def has_unopened_secrets(value: Any, _depth: int = 0) -> bool:
    if _depth >= _MAX_DEPTH:
        return is_sealed(value)
    if isinstance(value, dict):
        return any(has_unopened_secrets(item, _depth + 1) for item in value.values())
    if isinstance(value, list):
        return any(has_unopened_secrets(item, _depth + 1) for item in value)
    return is_sealed(value)


class SealedSecretsJSONB(TypeDecorator[Any]):
    """JSONB whose secret-named values are encrypted in the database (see module doc)."""

    impl = JSONB
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        return seal_secrets(value) if isinstance(value, (dict, list)) else value

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return open_secrets(value) if isinstance(value, (dict, list)) else value
