# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Encrypted values inside JSON settings, carried by a vault (``.fsdnvault``).

Some secrets live encrypted inside a JSON blob instead of a column of their own: a
phone's saved admin login (``settings.web_password``) and a camera's LPR API key
(``settings.lpr_config.api_key_encrypted``). A vault kept those blobs as stored, so
the values arrived encrypted under the old instance's key, which the restored instance
cannot open (found by the lab's ``.fsdnvault`` round trip, 2026-12-10).

For a vault, :func:`open_record_secrets` decrypts each such value into a side field of
the record, inside the passphrase-sealed payload, and :func:`reseal_record_secrets`
encrypts it again under the restoring instance's key, at the same place. The blob
itself keeps the old ciphertext, so an older FreeSDN that does not know the side field
drops it (a restore keeps model columns only) and stores what it always stored: an
opened value is never written to a settings blob in clear.

A value this instance cannot open (encrypted under a key it no longer has) raises
:class:`VaultSecretUnreadable`, so the vault is refused, as one with an unreadable
password column already is: a vault that seals a ciphertext nobody can open would
claim a secret it cannot give back (gate 01 follow-up).
"""

from __future__ import annotations

import copy
import re
from typing import Any

from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted

_SAFE_STEP = re.compile(r"[^A-Za-z0-9_-]")


class VaultSecretUnreadable(ValueError):
    """A stored secret this instance cannot open; the text names where, never what."""

    def __init__(self, record_id: Any, path: list[Any]) -> None:
        where = ".".join(_SAFE_STEP.sub("", str(step))[:64] for step in path)
        record = _SAFE_STEP.sub("", str(record_id))[:64] if record_id is not None else "?"
        super().__init__(
            f"the secret at {where} of record {record} cannot be opened with this instance's key"
        )


#: The side field of a vault record: ``{field: [{"path": [...], "value": str}]}``.
VAULT_OPEN_SECRETS = "vault_open_secrets"


def _opened(blob: Any, record_id: Any = None, field: str = "") -> list[dict[str, Any]]:
    """Each encrypted string in ``blob``: its path and its decrypted value.

    Raises :class:`VaultSecretUnreadable` for one this instance cannot open.
    """
    found: list[dict[str, Any]] = []

    def walk(node: Any, path: list[Any]) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, [*path, key])
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, [*path, index])
        elif isinstance(node, str) and is_encrypted(node):
            try:
                found.append({"path": path, "value": decrypt_credential(node)})
            except ValueError:
                raise VaultSecretUnreadable(record_id, [field, *path]) from None

    walk(blob, [])
    return found


def open_record_secrets(record: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    """Vault collect: add the opened values of ``record[field]`` as the side field."""
    opened = {
        field: items
        for field in fields
        if (items := _opened(record.get(field), record.get("id"), field))
    }
    if opened:
        record[VAULT_OPEN_SECRETS] = opened
    return record


def _has(node: Any, step: Any) -> bool:
    """``node[step]`` exists (a dict key or a list index)."""
    if isinstance(node, dict):
        return isinstance(step, str) and step in node
    if isinstance(node, list):
        return isinstance(step, int) and not isinstance(step, bool) and 0 <= step < len(node)
    return False


def _seal_at(blob: Any, path: Any, value: Any) -> None:
    """Encrypt ``value`` into ``blob`` at ``path``, only where a string already sits."""
    if not isinstance(path, list) or not path or not isinstance(value, str):
        return
    node = blob
    for step in path[:-1]:
        if not _has(node, step):
            return
        node = node[step]
    last = path[-1]
    if _has(node, last) and isinstance(node[last], str):
        node[last] = encrypt_credential(value)


def reseal_record_secrets(record: dict[str, Any]) -> dict[str, Any]:
    """Vault restore: put the side field's values back, encrypted under this key."""
    opened = record.pop(VAULT_OPEN_SECRETS, None)
    if not isinstance(opened, dict):
        return record
    for field, items in opened.items():
        blob = record.get(field)
        if not isinstance(blob, (dict, list)) or not isinstance(items, list):
            continue
        blob = copy.deepcopy(blob)
        for item in items:
            if isinstance(item, dict):
                _seal_at(blob, item.get("path"), item.get("value"))
        record[field] = blob
    return record
