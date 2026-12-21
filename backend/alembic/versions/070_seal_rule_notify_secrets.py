# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal alert rules' notification settings and automation rules' webhook addresses.

An alert rule's notification channels hold webhook and Teams URLs, signing secrets,
routing keys and headers; an automation rule's notify.webhook action holds the URL it
posts to. For most receivers the URL is itself the credential, and both were stored as
written, so a database dump or backup carried them (R20). The runtime seals them when a
rule is saved, opens them where a notification is sent, and replies show them masked.
This revision seals the values saved before, with the runtime's own seal
(``seal_channels`` and ``seal_value`` in ``app/core/channel_secrets.py``, the field key
derived from ``SECRET_KEY``).

Both tables are held whole before the first read, until the revision commits: an edit
an older API saved between the read and the write by id would have been lost. It is
replay-safe: a value already sealed is left alone, and a row is written only when
sealing changes it.

Downgrade opens the sealed values again, since the code before this revision sends the
stored value as it is; it stops, changing nothing, on one its key cannot open. It leaves
a check on each table that refuses a sealed value, which this revision's upgrade takes
away again: an API of this revision still running could write one once the downgrade
commits, and the older code could not open it (as 066 does).

Revision ID: 070_seal_rule_notify_secrets
Revises: 069_distribution_lifecycle_owed
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "070_seal_rule_notify_secrets"
down_revision: str | Sequence[str] | None = "069_distribution_lifecycle_owed"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

#: A sealed value: the seal's prefix and a Fernet token (its version byte and the high
#: bytes of its timestamp). Text typed with the prefix alone is not one.
_TOKEN = "fernet:gAAAAA"
#: (schema, table, column, the check the downgrade leaves).
_TABLES = (
    ("events", "alert_rules", "notification_channels", "alert_rules_channels_open_070"),
    ("core", "automation_rules", "actions", "automation_rules_actions_open_070"),
)
_BATCH = 500
_WEBHOOK_ACTION = "notify.webhook"
#: The handler posts to ``url``, else to ``recipient``.
_WEBHOOK_KEYS = ("url", "recipient")


def _refuse_offline() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left as
        # they were, and no later revision rewrites them (as 066).
        raise RuntimeError(
            "070 rewrites stored rows and cannot be written out as SQL "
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
    return sa.text(
        f"ALTER TABLE {schema}.{table} ADD CONSTRAINT {check} "
        f"CHECK (strpos(CAST({column} AS text), '\"{sealed}') = 0)"
    )


def _rows(bind: sa.Connection, schema: str, table: str, column: str) -> list[tuple[str, Any]]:
    # The first page has no lower bound: one starting after the nil UUID skipped a row
    # with that id (066, 12-18 recheck).
    first = sa.text(
        f"SELECT id::text, CAST({column} AS text) FROM {schema}.{table} ORDER BY id LIMIT :n"
    )
    later = sa.text(
        f"SELECT id::text, CAST({column} AS text) FROM {schema}.{table} "
        "WHERE id > CAST(CAST(:after AS text) AS uuid) ORDER BY id LIMIT :n"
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


def _seal_actions(actions: Any, seal_value: Callable[[Any], Any]) -> Any:
    """An automation rule's actions with each notify.webhook address sealed."""
    if not isinstance(actions, list):
        return actions
    sealed: list[Any] = []
    for action in actions:
        params = action.get("params") if isinstance(action, dict) else None
        if isinstance(params, dict) and action.get("action_type") == _WEBHOOK_ACTION:
            hidden = {key: seal_value(params[key]) for key in _WEBHOOK_KEYS if key in params}
            action = {**action, "params": {**params, **hidden}}
        sealed.append(action)
    return sealed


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
                f"070 downgrade: {where} holds a value this SECRET_KEY cannot open; nothing "
                "was changed. Run the downgrade with the key that sealed it, or delete "
                "that rule first."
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


def upgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    tables = _present(bind)
    _lock(bind, tables)
    from app.core.channel_secrets import seal_channels, seal_value

    seal: dict[str, Callable[[Any], Any]] = {
        "notification_channels": seal_channels,
        "actions": lambda actions: _seal_actions(actions, seal_value),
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
            logger.info("070: sealed %s.%s.%s in %d row(s)", schema, table, column, written)


def downgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    tables = _present(bind)
    _lock(bind, tables)
    from app.core.security_utils import decrypt_field

    # Every row is opened before any is written: one that cannot be opened stops the
    # downgrade with nothing changed.
    opened: list[tuple[str, str, str, str, Any]] = []
    for schema, table, column, _check in tables:
        for row_id, value in _rows(bind, schema, table, column):
            plain = _opened(value, decrypt_field, f"{schema}.{table} row {row_id}")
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
        logger.info("070 downgrade: opened %d row(s)", len(opened))
