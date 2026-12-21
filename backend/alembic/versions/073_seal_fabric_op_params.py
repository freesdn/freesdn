# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal the parameters of an automation rule's fabric.operation actions.

An automation rule's fabric.operation action runs a catalogue operation with its
``operation_params``: fabric.webhook's name the URL it posts to and its request headers,
fabric.notify's the notification channels (webhook URLs, signing secrets, keys). They were
stored as written, so a database dump or backup carried them (R23). The runtime seals
each value a reply hides when a rule is saved and opens it where the operation runs;
replies show it masked. This revision seals the values saved before, with the runtime's
own seal (``seal_channels`` in ``app/core/channel_secrets.py``, the field key derived from
``SECRET_KEY``). Only a fabric.operation action's ``operation_params`` are sealed: a
webhook action's address is 070's, and every other parameter is used as written.

The table is held whole before the first read, until the revision commits: an edit an
older API saved between the read and the write by id would have been lost. It is
replay-safe: a value already sealed is left alone, and a row is written only when
sealing changes it.

Downgrade opens the sealed values again, since the code before this revision runs the
operation with the stored value as it is; it stops, changing nothing, on one its key
cannot open. It leaves a check that refuses a sealed value in a fabric.operation action's
parameters, which this revision's upgrade takes away again: an API of this revision still
running could write one once the downgrade commits, and the older code could not open it
(as 066, 070 and 071 do). A webhook action's sealed address stays sealed for 070's code.

Revision ID: 073_seal_fabric_op_params
Revises: 072_unrunnable_schedules_off
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "073_seal_fabric_op_params"
down_revision: str | Sequence[str] | None = "072_unrunnable_schedules_off"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

#: A sealed value: the seal's prefix and a Fernet token (its version byte and the high
#: bytes of its timestamp). Text typed with the prefix alone is not one.
_TOKEN = "fernet:gAAAAA"
_SCHEMA = "core"
_TABLE = "automation_rules"
_COLUMN = "actions"
_CHECK = "automation_rules_fabric_params_open_073"
_FABRIC = "fabric.operation"
_PARAMS = "operation_params"
_BATCH = 500


def _refuse_offline() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left as
        # they were, and no later revision rewrites them (as 066, 070 and 071).
        raise RuntimeError(
            "073 rewrites stored rows and cannot be written out as SQL "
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
    # The colon escaped: text() takes ``:name`` for a bind parameter. Only a value in a
    # fabric.operation action's parameters: a webhook action's address sealed by 070
    # is not refused.
    sealed = _TOKEN.replace(":", "\\:")
    path = (
        f'$[*] ? (@.action_type == "{_FABRIC}").params.{_PARAMS}.** '
        f'? (@ starts with "{sealed}")'
    )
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


def _is_fabric(action: Any) -> bool:
    return isinstance(action, dict) and action.get("action_type") == _FABRIC


def _each_operation(actions: Any, change: Callable[[dict[str, Any]], Any]) -> Any:
    """``actions`` with ``change`` applied to each fabric.operation action's
    ``operation_params``; every other action as it is."""
    if not isinstance(actions, list):
        return actions
    out: list[Any] = []
    for action in actions:
        params = action.get("params") if isinstance(action, dict) else None
        inner = params.get(_PARAMS) if isinstance(params, dict) else None
        if _is_fabric(action) and isinstance(inner, dict):
            action = {**action, "params": {**params, _PARAMS: change(inner)}}
        out.append(action)
    return out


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
                f"073 downgrade: {where} holds a value this SECRET_KEY cannot open; nothing "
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


def upgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    if not _present(bind):
        return
    _lock(bind)
    from app.core.channel_secrets import seal_channels

    # The check a downgrade left goes first: the values below are sealed.
    bind.execute(_drop_check())
    written = 0
    for row_id, actions in _rows(bind):
        sealed = _each_operation(actions, seal_channels)
        if sealed != actions:
            _write(bind, row_id, sealed)
            written += 1
    if written:
        logger.info("073: sealed fabric operation parameters in %d rule(s)", written)


def downgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    if not _present(bind):
        return
    _lock(bind)
    from app.core.security_utils import decrypt_field

    # Every row is opened before any is written: one that cannot be opened stops the
    # downgrade with nothing changed.
    opened: list[tuple[str, Any]] = []
    for row_id, actions in _rows(bind):
        where = f"{_SCHEMA}.{_TABLE} row {row_id}"
        plain = _each_operation(actions, lambda inner, w=where: _opened(inner, decrypt_field, w))
        if plain != actions:
            opened.append((row_id, plain))
    for row_id, plain in opened:
        _write(bind, row_id, plain)
    # An API of this revision still running waits on the lock above with a sealed value
    # to write. Let in once this commits, the older code could not open it: the check
    # refuses it. Dropped first, so a downgrade run again adds it once.
    bind.execute(_drop_check())
    bind.execute(_add_check())
    if opened:
        logger.info("073 downgrade: opened %d rule(s)", len(opened))
