# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal the secrets that device configurations and controller answers keep in plain text.

Enterprise configuration kept RADIUS secrets, pre-shared keys and SNMP communities in
plain JSONB: a device's desired, pushed and running configuration, its drift details
and overrides, the configuration templates, the bulk operations' payloads and the
configuration versions' snapshots. A staged change's ``applied_response`` kept what a
controller echoed back, the secret it was sent included. A database dump or backup
carried them (security review 2026-12-12). These columns now seal every value under a
secret-named key on write and open it on load, as the staged payload does since 041
(``app/core/staged_secrets.py``); this revision seals the rows written before it.

It uses the runtime's own seal (the credential key derived from ``SECRET_KEY``), as
041 did, and is replay-safe: sealed values, Fernet tokens, ``***`` and empty values are
left alone, and a row is written only when sealing changes it. Only the sealed column
changes (``updated_at`` stays).

Downgrade opens them again: the code before this revision reads these columns as plain
JSONB and would push a sealed value to a device as the secret. A value that cannot be
opened (the key changed) would be pushed so: the downgrade stops and changes nothing,
naming how many there are (12-17 evening security review, SEAL-CONFIG, Medium).

Revision ID: 061_seal_enterprise_config
Revises: 060_vlan_record_stamp
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "061_seal_enterprise_config"
down_revision: str | Sequence[str] | None = "060_vlan_record_stamp"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

#: (schema, table, columns) whose values are sealed.
COLUMNS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "devices",
        "device_configs",
        ("desired_config", "pushed_config", "running_config", "drift_details", "device_overrides"),
    ),
    ("core", "config_templates", ("config",)),
    ("devices", "bulk_operations", ("config",)),
    ("enterprise", "config_versions", ("config_snapshot",)),
    ("core", "adapter_pending_changes", ("applied_response",)),
)
_BATCH = 500
_NIL = "00000000-0000-0000-0000-000000000000"


def _rewrite(schema: str, table: str, column: str, change: Callable[[Any], Any]) -> int:
    """Run ``change`` over every row's ``column``; write back the rows it changes."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table(table, schema=schema):
        return 0
    if column not in {c["name"] for c in inspector.get_columns(table, schema=schema)}:
        return 0
    select = sa.text(
        f"SELECT id::text, {column}::text FROM {schema}.{table} "
        f"WHERE id > CAST(CAST(:after AS text) AS uuid) AND {column} IS NOT NULL "
        "ORDER BY id LIMIT :n"
    )
    update = sa.text(
        f"UPDATE {schema}.{table} SET {column} = CAST(CAST(:value AS text) AS jsonb) "
        "WHERE id = CAST(CAST(:id AS text) AS uuid)"
    )
    written = 0
    after = _NIL
    while True:
        rows = bind.execute(select, {"after": after, "n": _BATCH}).all()
        if not rows:
            return written
        for row_id, text in rows:
            value = json.loads(text)
            changed = change(value)
            if changed != value:
                bind.execute(update, {"value": json.dumps(changed), "id": row_id})
                written += 1
        after = rows[-1][0]


def _all(change: Callable[[Any], Any], verb: str) -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left
        # as they were, and no later revision rewrites them (12-18 review).
        raise RuntimeError(
            "061 rewrites stored rows and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )
    for schema, table, columns in COLUMNS:
        for column in columns:
            written = _rewrite(schema, table, column, change)
            if written:
                logger.info("061: %s %s.%s.%s in %d row(s)", verb, schema, table, column, written)


def upgrade() -> None:
    from app.core.staged_secrets import seal_secrets

    _all(seal_secrets, "sealed")


def downgrade() -> None:
    from app.core.staged_secrets import has_unopened_secrets, open_secrets

    unopened = 0

    def _open(value: Any) -> Any:
        nonlocal unopened
        opened = open_secrets(value)
        if has_unopened_secrets(opened):
            unopened += 1
        return opened

    _all(_open, "opened")
    if unopened:
        # Raised inside the migration's transaction: every row opened above goes back.
        raise RuntimeError(
            f"061 downgrade: {unopened} row(s) hold a sealed value this SECRET_KEY cannot "
            "open, and the code before 061 would send it to a device as the secret. "
            "Nothing was changed: run the downgrade with the key they were sealed with, "
            "or clear those settings first."
        )
