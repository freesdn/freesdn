# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal the custom header values of the notification providers.

A generic webhook sends its ``headers`` (header name to value) with every message, and a
header holds a credential as often as not (``Authorization: Bearer ...``, an API key
header). They were stored as written, so a database dump or backup carried them, and the
provider list showed them whole (SORT row N9). The runtime seals each header value when a
provider is saved and opens it where the message is sent; replies show the names with the
values masked. This revision seals the values saved before, with the runtime's own seal
(``encrypt_credential``, the credential key derived from ``SECRET_KEY``, as 063). The
header names stay as they are.

The table is held whole before the first read, until the revision commits: an edit an
older API saved between the read and the write by id would have been lost. It is
replay-safe: a value already sealed, and an empty or non-text one, is left alone, and a
row is written only when sealing changes it.

Downgrade opens the sealed values again, since the code before this revision sends the
stored header value as it is; it stops, changing nothing, on one its key cannot open. It
leaves a check that refuses a sealed value in a provider's headers, which this revision's
upgrade takes away again: an API of this revision still running could write one once the
downgrade commits, and the older code would send it sealed (as 066, 070, 071 and 073 do).
The values 063 sealed stay sealed: the older code opens those.

Revision ID: 074_seal_provider_headers
Revises: 073_seal_fabric_op_params
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "074_seal_provider_headers"
down_revision: str | Sequence[str] | None = "073_seal_fabric_op_params"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

_SCHEMA = "core"
_TABLE = "notification_providers"
_COLUMN = "config"
_CHECK = "notification_providers_headers_open_074"
#: The config key the runtime keeps the headers under, compared in lower case
#: (``NotificationService._HEADER_CONFIG_KEYS``).
_HEADERS = "headers"
_BATCH = 500


def _refuse_offline() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left as
        # they were, and no later revision rewrites them (as 063, 066, 070, 071, 073).
        raise RuntimeError(
            "074 rewrites stored rows and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )


def _present(bind: sa.Connection) -> bool:
    return bool(sa.inspect(bind).has_table(_TABLE, schema=_SCHEMA))


def _lock(bind: sa.Connection) -> None:
    # The strongest mode, taken first, before any read: the check the downgrade adds
    # and the one the upgrade drops need it, and a lock raised to it later can deadlock
    # with a writer that read the table first.
    bind.execute(sa.text(f"LOCK TABLE {_SCHEMA}.{_TABLE} IN ACCESS EXCLUSIVE MODE"))


def _drop_check() -> sa.TextClause:
    return sa.text(f"ALTER TABLE {_SCHEMA}.{_TABLE} DROP CONSTRAINT IF EXISTS {_CHECK}")


def _add_check() -> sa.TextClause:
    # A sealed value as ``is_encrypted`` tells one: a Fernet token (its version byte and
    # the high bytes of its timestamp), 100 characters or more. Only under the key the
    # older code sends headers from.
    path = f'$.{_HEADERS}.* ? (@ like_regex "^gAAAAA.{{94,}}")'
    return sa.text(
        f"ALTER TABLE {_SCHEMA}.{_TABLE} ADD CONSTRAINT {_CHECK} "
        f"CHECK (NOT jsonb_path_exists({_COLUMN}, '{path}'))"
    )


def _rows(bind: sa.Connection) -> list[tuple[str, Any]]:
    # The first page has no lower bound: one starting after the nil UUID skipped a row
    # with that id (066, 12-18 recheck). A row holding nothing has nothing to seal.
    first = sa.text(
        f"SELECT id::text, CAST({_COLUMN} AS text) FROM {_SCHEMA}.{_TABLE} "
        f"WHERE {_COLUMN} IS NOT NULL ORDER BY id LIMIT :n"
    )
    later = sa.text(
        f"SELECT id::text, CAST({_COLUMN} AS text) FROM {_SCHEMA}.{_TABLE} "
        f"WHERE {_COLUMN} IS NOT NULL AND id > CAST(CAST(:after AS text) AS uuid) "
        "ORDER BY id LIMIT :n"
    )
    out: list[tuple[str, Any]] = []
    after: str | None = None
    while True:
        if after is None:
            rows = bind.execute(first, {"n": _BATCH}).all()
        else:
            rows = bind.execute(later, {"after": after, "n": _BATCH}).all()
        if not rows:
            return out
        out.extend((row_id, None if text is None else json.loads(text)) for row_id, text in rows)
        after = rows[-1][0]


def _write(bind: sa.Connection, row_id: str, value: Any) -> None:
    bind.execute(
        sa.text(
            f"UPDATE {_SCHEMA}.{_TABLE} SET {_COLUMN} = CAST(CAST(:value AS text) AS jsonb) "
            "WHERE id = CAST(CAST(:id AS text) AS uuid)"
        ),
        {"value": json.dumps(value), "id": row_id},
    )


def _each_header(config: Any, change: Callable[[Any], Any]) -> Any:
    """``config`` with ``change`` applied to each header value; the rest as it is."""
    if not isinstance(config, dict):
        return config
    out: dict[str, Any] = {}
    for key, value in config.items():
        if isinstance(key, str) and key.lower() == _HEADERS and isinstance(value, dict):
            out[key] = {name: change(item) for name, item in value.items()}
        else:
            out[key] = value
    return out


def seal(config: Any) -> Any:
    """``config`` with every plain header value sealed."""
    from app.core.crypto import encrypt_credential, is_encrypted

    def _sealed(value: Any) -> Any:
        if isinstance(value, str) and value and not is_encrypted(value):
            return encrypt_credential(value)
        return value

    return _each_header(config, _sealed)


def _opened(config: Any, where: str) -> Any:
    """``config`` with every sealed header value opened; raises, naming the row and
    never the value, on one this key cannot open."""
    from app.core.crypto import decrypt_credential, is_encrypted

    def _open(value: Any) -> Any:
        if not isinstance(value, str) or not is_encrypted(value):
            return value
        try:
            return decrypt_credential(value)
        except Exception as exc:  # noqa: BLE001 - name the row, never the value
            raise RuntimeError(
                f"074 downgrade: {where} holds a header value this SECRET_KEY cannot "
                "open; nothing was changed. Run the downgrade with the key that sealed "
                "it, or delete that provider first."
            ) from exc

    return _each_header(config, _open)


def upgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    if not _present(bind):
        return
    _lock(bind)
    # The check a downgrade left goes first: the values below are sealed.
    bind.execute(_drop_check())
    written = 0
    for row_id, config in _rows(bind):
        sealed = seal(config)
        if sealed != config:
            _write(bind, row_id, sealed)
            written += 1
    if written:
        logger.info("074: sealed the header values of %d provider(s)", written)


def downgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    if not _present(bind):
        return
    _lock(bind)
    # Every row is opened before any is written: one that cannot be opened stops the
    # downgrade with nothing changed.
    opened: list[tuple[str, Any]] = []
    for row_id, config in _rows(bind):
        plain = _opened(config, f"{_SCHEMA}.{_TABLE} row {row_id}")
        if plain != config:
            opened.append((row_id, plain))
    for row_id, plain in opened:
        _write(bind, row_id, plain)
    # An API of this revision still running waits on the lock above with a sealed value
    # to write. Let in once this commits, the older code would send it sealed: the check
    # refuses it. Dropped first, so a downgrade run again adds it once.
    bind.execute(_drop_check())
    bind.execute(_add_check())
    if opened:
        logger.info("074 downgrade: opened the header values of %d provider(s)", len(opened))
