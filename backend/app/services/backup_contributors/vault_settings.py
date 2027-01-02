# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Encrypted values carried by a vault (``.fsdnvault``).

A vault opens every sealed value into its passphrase-sealed payload, and the restore
encrypts it again under the restoring instance's key. :class:`VaultSecrets` does the
opening for every collector.

Some secrets live encrypted inside a JSON blob instead of a column of their own: a
phone's saved admin login (``settings.web_password``) and a camera's LPR API key
(``settings.lpr_config.api_key_encrypted``). A vault kept those blobs as stored, so
the values arrived encrypted under the old instance's key, which the restored instance
cannot open (found by the lab's ``.fsdnvault`` round trip, 2026-12-10). Such a value
travels in a side field of the record, and :func:`reseal_record_secrets` puts it back at
the same place. The blob itself keeps the old ciphertext, so an older FreeSDN that does
not know the side field drops it (a restore keeps model columns only) and stores what it
always stored: an opened value is never written to a settings blob in clear.

A value this instance cannot open (encrypted under a key it no longer has) is left out
(E614). It used to refuse the vault, so one dead login meant no backup at all. The record
says which value is missing (:data:`VAULT_LEFT_OUT`), the backup's row counts such records,
and a restore over a record that is still there keeps its secret together with the
address that secret is sent to (``StoredLogin``): today's password never goes to the
address in the backup.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Collection
from typing import Any, NamedTuple

from cryptography.fernet import InvalidToken

from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.core.url_secrets import reply_text

#: The side field of a vault record: ``{field: [{"path": [...], "value": str}]}``.
VAULT_OPEN_SECRETS = "vault_open_secrets"
#: The side field that says which values are not what the source had: a list of paths, the
#: column first. A mark of its own, because an empty value is also a healthy one.
VAULT_LEFT_OUT = "vault_left_out"

# A warning names this many records of a kind, each cut to this length, and counts the rest.
MAX_NAMED = 20
_MAX_NAME = 64

#: The kinds sealed under a key that comes from SECRET_KEY alone (``encrypt_field``). The key
#: of every other kind comes from SECRET_KEY and ENCRYPTION_SALT.
_WITHOUT_SALT = frozenset({"users", "sso_providers"})
#: This many records of which none opens mean a wrong key, as for the check at start-up. One
#: or two can be leftovers of an earlier key.
_WRONG_KEY_RECORDS = 3


class _Kind(NamedTuple):
    """The words for one kind of record: the kind, its secret, and what a restore over an
    existing record leaves as it is on this system.

    A reply hides a whole text that has a word like "password" somewhere before a colon
    (``reply_text``), so ``plural`` and ``kept``, which stand before one, have none.
    """

    plural: str
    secret: str
    kept: str


_KINDS = {
    "controllers": _Kind("controllers", "login", "address and login"),
    "credentials": _Kind("saved logins", "credential", "content"),
    "vpn_connections": _Kind("VPN connections", "configuration or key", "address and login"),
    "gateway_connections": _Kind("gateways", "login", "address and login"),
    "nvrs": _Kind("recorders", "password", "address and login"),
    "cameras": _Kind("cameras", "password or key", "address and login"),
    "pbx": _Kind("phone systems", "password", "address and login"),
    "extensions": _Kind("extensions", "password", "login"),
    "config_templates": _Kind("phone templates", "password", "server and login"),
    "phones": _Kind("phones", "password", "address and login"),
    "sso_providers": _Kind("sign-in providers", "secret", "state"),
    "users": _Kind("accounts", "second factor", "second factor"),
}


def record_name(record: dict[str, Any]) -> str:
    """How a warning names an archived record; text somebody typed, so checked."""
    for field in ("name", "username", "email", "extension_number"):
        if isinstance(value := record.get(field), str) and value:
            # Judged whole: a cut one no longer shows that there is a password in it.
            return reply_text(value)[:_MAX_NAME]
    return str(record.get("id"))[:_MAX_NAME]


def listed(names: list[str]) -> str:
    """At most 20 names, then how many more there are."""
    more = len(names) - MAX_NAMED
    return ", ".join(names[:MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


def _open_credential(value: Any) -> Any:
    return decrypt_credential(value) if isinstance(value, str) and is_encrypted(value) else value


def sealed_values(blob: Any) -> list[tuple[list[Any], str]]:
    """Each encrypted string in ``blob``: its path and its ciphertext."""
    found: list[tuple[list[Any], str]] = []

    def walk(node: Any, path: list[Any]) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, [*path, key])
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, [*path, index])
        elif isinstance(node, str) and is_encrypted(node):
            found.append((path, node))

    walk(blob, [])
    return found


def _remove_at(blob: Any, path: list[Any]) -> None:
    """Take the value at ``path`` out; a list keeps its length, so other paths hold."""
    node = blob
    for step in path[:-1]:
        node = node[step]
    if isinstance(node, dict):
        del node[path[-1]]
    else:
        node[path[-1]] = ""


class VaultSecrets:
    """The kinds of record one collector opened a sealed value of, and the names of the
    records it could not open one of. A value that was never sealed passes through and is
    not counted."""

    def __init__(self) -> None:
        self.opened: set[str] = set()
        self.left_out: dict[str, list[str]] = {}

    def open(
        self,
        record: dict[str, Any],
        path: list[Any],
        value: Any,
        kind: str,
        opener: Callable[[Any], Any] = _open_credential,
        *,
        named: bool = True,
    ) -> tuple[bool, Any]:
        """``(True, opened value)``, or ``(False, None)`` with the mark on ``record``."""
        try:
            opened = opener(value)
        except (ValueError, InvalidToken):
            if named and VAULT_LEFT_OUT not in record:
                self.left_out.setdefault(kind, []).append(record_name(record))
            record.setdefault(VAULT_LEFT_OUT, []).append(path)
            return False, None
        if opened != value:
            self.opened.add(kind)
        return True, opened

    def columns(
        self,
        record: dict[str, Any],
        values: dict[str, Any],
        kind: str,
        opener: Callable[[Any], Any] = _open_credential,
    ) -> dict[str, Any]:
        """Add ``values`` to ``record``, opened. One that cannot be opened stays absent."""
        for field, value in values.items():
            ok, opened = self.open(record, [field], value, kind, opener)
            if ok:
                record[field] = opened
        return record

    def settings(
        self, record: dict[str, Any], fields: tuple[str, ...], kind: str
    ) -> dict[str, Any]:
        """Add the opened values inside the JSON ``fields`` as the side field, and take
        those that cannot be opened out of them."""
        side: dict[str, list[dict[str, Any]]] = {}
        for field in fields:
            lost: list[list[Any]] = []
            for path, sealed in sealed_values(record.get(field)):
                ok, opened = self.open(record, [field, *path], sealed, kind)
                if ok:
                    side.setdefault(field, []).append({"path": path, "value": opened})
                else:
                    lost.append(path)
            if lost:
                record[field] = copy.deepcopy(record[field])
                for path in lost:
                    _remove_at(record[field], path)
        if side:
            record[VAULT_OPEN_SECRETS] = side
        return record

    def metadata(self) -> dict[str, Any]:
        """For the contributor's payload; read by the service that assembles the backup."""
        return {
            **({"secrets_opened": sorted(self.opened)} if self.opened else {}),
            **({"secrets_left_out": self.left_out} if self.left_out else {}),
        }


def left_out_of_backup(left_out: dict[str, list[str]], *, by_name: bool = False) -> list[str]:
    """One warning per kind of record that lacks a secret in a full backup.

    Every active user reads the backup's row, so that counts them. ``by_name`` is for the
    super administrator who makes the backup, in the reply only.
    """
    notes = []
    for kind, names in left_out.items():
        words = _KINDS[kind]
        count = f"{len(names)} {words.plural.removesuffix('s')}(s)"
        if kind == "users":
            who = (
                f"These accounts are stored as inactive and without a second factor: "
                f"{listed(names)}. It cannot be opened here."
                if by_name
                else f"{count} are stored as inactive and without their second factor, because "
                "it cannot be opened here. A restore names them, and so does its preview."
            )
            notes.append(f"{who} Reset the second factor of each, then make a new backup.")
            continue
        which = (
            f"These {words.plural} are incomplete in this backup: {listed(names)}. Their "
            f"{words.secret} is stored under the key of another installation and cannot be "
            "opened here."
            if by_name
            else f"{count} are incomplete in this backup, because their {words.secret} is "
            "stored under the key of another installation and cannot be opened here. A restore "
            "names them, and so does its preview."
        )
        switched_off = (
            " Until then a restore brings them back switched off."
            if kind == "sso_providers"
            else ""
        )
        notes.append(f"{which} Enter it again for each, then make a new backup.{switched_off}")
    return notes


def key_is_shown_right(opened: Collection[str]) -> bool:
    """Whether a secret opened that needs both SECRET_KEY and ENCRYPTION_SALT."""
    return not _WITHOUT_SALT.issuperset(opened)


def under_another_key(
    opened: Collection[str], left_out: dict[str, list[str]]
) -> dict[str, list[str]]:
    """The records that show that this installation has the wrong key; none if they do not.

    ``opened`` are the kinds of which a secret opened. A second factor that opens says
    nothing about ENCRYPTION_SALT, so the others are then judged by themselves.
    """
    if key_is_shown_right(opened):
        return {}
    failed = {k: names for k, names in left_out.items() if not (opened and k in _WITHOUT_SALT)}
    return failed if sum(map(len, failed.values())) >= _WRONG_KEY_RECORDS else {}


def nothing_opened(left_out: dict[str, list[str]], *, only_the_salt: bool = False) -> str:
    """Why a full backup is refused when the key of this installation is not the one its
    secrets were stored under (``under_another_key``)."""
    counts = ", ".join(f"{len(names)} {_KINDS[kind].plural}" for kind, names in left_out.items())
    if only_the_salt:
        return (
            "None of the stored logins of devices and services can be opened here, while a "
            "second factor or a sign-in provider can. So ENCRYPTION_SALT is not the one they "
            f"were stored with, and no archive was stored. This concerns {counts}. Put the old "
            "value back in the env file and run install.sh again or docker compose up -d; a "
            "restart does not read the file. If it is lost, enter these logins again, then "
            "retry the backup."
        )
    return (
        "None of the stored secrets can be opened with the key of this installation, so a full "
        f"backup would hold none of them, and no archive was stored. This concerns {counts}. "
        "If SECRET_KEY or ENCRYPTION_SALT was changed, put the old value back in the env file "
        "and run install.sh again or docker compose up -d; a restart does not read the file. If "
        "it is lost, enter these secrets again, then retry the backup."
    )


def left_out_of_restore(kind: str, kept: list[str], missing: list[str]) -> list[str]:
    """For the restore report. ``kept`` are the records that were here already, ``missing``
    those this restore created without the value."""
    words = _KINDS[kind]
    notes = []
    if kept:
        notes.append(
            f"These {words.plural} keep the {words.kept} they have on this system: "
            f"{listed(kept)}. The backup could not open their {words.secret}."
        )
    if missing and kind == "users":
        notes.append(
            "These accounts came back inactive and without a second factor, because the backup "
            f"could not open it: {listed(missing)}. Activate one only when its owner sets up a "
            "second factor again right after the first sign-in."
        )
    elif missing and kind == "sso_providers":
        notes.append(
            f"These sign-in providers came back switched off: {listed(missing)}. The backup "
            "could not open their secret. Enter it for each, then switch the provider on."
        )
    elif missing:
        notes.append(
            f"These {words.plural} came back incomplete: {listed(missing)}. The backup could not "
            f"open their {words.secret}, so enter it again for each."
        )
    return notes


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
