# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal the notification settings of SLA policies, correlation rules, agents and agent
schedules, and the address a recorded notification retry sends to.

SLA policies, correlation rules, agents (their offline alert) and agent schedules hold
notification channels as alert rules do: webhook and Teams URLs, signing secrets, keys
and headers, stored as written, so a database dump or backup carried them (R22). A
notification delivery's recorded retry kept the address it sends to as it was opened, a
webhook URL included (R24). The runtime seals them when they are saved and opens them
where a notification is sent; replies show the settings masked, as before. This revision
seals the values saved before, with the runtime's own seal (``seal_channels`` and
``seal_value`` in ``app/core/channel_secrets.py``, the field key derived from
``SECRET_KEY``). Of a retry, only the address is sealed: its body is sent as written.

Every table is held whole before the first read, until the revision commits: an edit an
older API saved between the read and the write by id would have been lost. It is
replay-safe: a value already sealed is left alone, and a row is written only when
sealing changes it.

Downgrade opens the sealed values again, since the code before this revision sends the
stored value as it is; it stops, changing nothing, on one its key cannot open. It leaves
a check on each table that refuses a sealed value, which this revision's upgrade takes
away again: an API of this revision still running could write one once the downgrade
commits, and the older code could not open it (as 066 and 070 do).

Revision ID: 071_seal_channels_and_retries
Revises: 070_seal_rule_notify_secrets
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "071_seal_channels_and_retries"
down_revision: str | Sequence[str] | None = "070_seal_rule_notify_secrets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

#: A sealed value: the seal's prefix and a Fernet token (its version byte and the high
#: bytes of its timestamp). Text typed with the prefix alone is not one.
_TOKEN = "fernet:gAAAAA"
_CHANNELS = "notification_channels"
_RETRY = "retry_payload"
#: The key of a recorded retry that holds the address it sends to.
_RECIPIENT = "recipient"
#: (schema, table, column, the check the downgrade leaves).
_TABLES = (
    ("core", "sla_policies", _CHANNELS, "sla_policies_channels_open_071"),
    ("events", "correlation_rules", _CHANNELS, "correlation_rules_channels_open_071"),
    ("agents", "remote_agents", _CHANNELS, "remote_agents_channels_open_071"),
    ("agents", "agent_schedules", _CHANNELS, "agent_schedules_channels_open_071"),
    ("core", "notification_deliveries", _RETRY, "notification_deliveries_retry_open_071"),
)
_BATCH = 500


def _refuse_offline() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left as
        # they were, and no later revision rewrites them (as 066 and 070).
        raise RuntimeError(
            "071 rewrites stored rows and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )


def _present(bind: sa.Connection) -> list[tuple[str, str, str, str]]:
    inspector = sa.inspect(bind)
    return [entry for entry in _TABLES if inspector.has_table(entry[1], schema=entry[0])]


def _lock(bind: sa.Connection, tables: list[tuple[str, str, str, str]]) -> None:
    # The strongest mode, taken first, before any read: the check the downgrade adds
    # and the one the upgrade drops need it, and a lock raised to it later can deadlock
    # with a writer that read the table first.
    for schema, table, _column, _check in tables:
        bind.execute(sa.text(f"LOCK TABLE {schema}.{table} IN ACCESS EXCLUSIVE MODE"))


def _drop_check(schema: str, table: str, check: str) -> sa.TextClause:
    return sa.text(f"ALTER TABLE {schema}.{table} DROP CONSTRAINT IF EXISTS {check}")


def _add_check(schema: str, table: str, column: str, check: str) -> sa.TextClause:
    # The colon escaped: text() takes ``:name`` for a bind parameter.
    sealed = _TOKEN.replace(":", "\\:")
    if column == _RETRY:
        # Only a retry's address: a body that quotes a sealed value is not refused.
        condition = f"left({column} ->> '{_RECIPIENT}', {len(_TOKEN)}) IS DISTINCT FROM '{sealed}'"
    else:
        condition = f"strpos(CAST({column} AS text), '\"{sealed}') = 0"
    return sa.text(f"ALTER TABLE {schema}.{table} ADD CONSTRAINT {check} CHECK ({condition})")


def _rows(bind: sa.Connection, schema: str, table: str, column: str) -> list[tuple[str, Any]]:
    # The first page has no lower bound: one starting after the nil UUID skipped a row
    # with that id (066, 12-18 recheck). A row holding nothing has nothing to seal.
    first = sa.text(
        f"SELECT id::text, CAST({column} AS text) FROM {schema}.{table} "
        f"WHERE {column} IS NOT NULL ORDER BY id LIMIT :n"
    )
    later = sa.text(
        f"SELECT id::text, CAST({column} AS text) FROM {schema}.{table} "
        f"WHERE {column} IS NOT NULL AND id > CAST(CAST(:after AS text) AS uuid) "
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


def _write(
    bind: sa.Connection, schema: str, table: str, column: str, row_id: str, value: Any
) -> None:
    bind.execute(
        sa.text(
            f"UPDATE {schema}.{table} SET {column} = CAST(CAST(:value AS text) AS jsonb) "
            "WHERE id = CAST(CAST(:id AS text) AS uuid)"
        ),
        {"value": json.dumps(value), "id": row_id},
    )


def _seal_retry(payload: Any, seal_value: Callable[[Any], Any]) -> Any:
    """A recorded retry with the address it sends to sealed."""
    if not isinstance(payload, dict) or not isinstance(payload.get(_RECIPIENT), str):
        return payload
    return {**payload, _RECIPIENT: seal_value(payload[_RECIPIENT])}


def _opened(value: Any, decrypt: Callable[[str], str], where: str) -> Any:
    """``value`` with each sealed value in it opened; raises, naming the row and never
    the value, on one this key cannot open."""
    if isinstance(value, str):
        if not value.startswith(_TOKEN):
            return value
        try:
            text = decrypt(value)
        except Exception as exc:  # noqa: BLE001 - name the row, never the value
            raise RuntimeError(
                f"071 downgrade: {where} holds a value this SECRET_KEY cannot open; nothing "
                "was changed. Run the downgrade with the key that sealed it, or delete "
                "that record first."
            ) from exc
        try:
            return json.loads(text)
        except ValueError:
            return text
    if isinstance(value, dict):
        return {key: _opened(item, decrypt, where) for key, item in value.items()}
    if isinstance(value, list):
        return [_opened(item, decrypt, where) for item in value]
    return value


def _opened_retry(payload: Any, decrypt: Callable[[str], str], where: str) -> Any:
    """A recorded retry with its address opened, and only its address."""
    if not isinstance(payload, dict) or _RECIPIENT not in payload:
        return payload
    return {**payload, _RECIPIENT: _opened(payload[_RECIPIENT], decrypt, where)}


def upgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    tables = _present(bind)
    _lock(bind, tables)
    from app.core.channel_secrets import seal_channels, seal_value

    seal: dict[str, Callable[[Any], Any]] = {
        _CHANNELS: seal_channels,
        _RETRY: lambda payload: _seal_retry(payload, seal_value),
    }
    for schema, table, column, check in tables:
        # The check a downgrade left goes first: the values below are sealed.
        bind.execute(_drop_check(schema, table, check))
        written = 0
        for row_id, value in _rows(bind, schema, table, column):
            sealed = seal[column](value)
            if sealed != value:
                _write(bind, schema, table, column, row_id, sealed)
                written += 1
        if written:
            logger.info("071: sealed %s.%s.%s in %d row(s)", schema, table, column, written)


def downgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    tables = _present(bind)
    _lock(bind, tables)
    from app.core.security_utils import decrypt_field

    opener: dict[str, Callable[[Any, str], Any]] = {
        _CHANNELS: lambda value, where: _opened(value, decrypt_field, where),
        _RETRY: lambda value, where: _opened_retry(value, decrypt_field, where),
    }
    # Every row is opened before any is written: one that cannot be opened stops the
    # downgrade with nothing changed.
    opened: list[tuple[str, str, str, str, Any]] = []
    for schema, table, column, _check in tables:
        for row_id, value in _rows(bind, schema, table, column):
            plain = opener[column](value, f"{schema}.{table} row {row_id}")
            if plain != value:
                opened.append((schema, table, column, row_id, plain))
    for schema, table, column, row_id, plain in opened:
        _write(bind, schema, table, column, row_id, plain)
    # An API of this revision still running waits on the lock above with a sealed value
    # to write. Let in once this commits, the older code could not open it: the check
    # refuses it. Dropped first, so a downgrade run again adds it once.
    for schema, table, column, check in tables:
        bind.execute(_drop_check(schema, table, check))
        bind.execute(_add_check(schema, table, column, check))
    if opened:
        logger.info("071 downgrade: opened %d row(s)", len(opened))
