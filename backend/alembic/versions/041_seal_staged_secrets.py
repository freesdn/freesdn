# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal the secrets that staged changes written before this revision keep in plain text.

``core.adapter_pending_changes.payload`` kept a staged write's secrets in plain text: a
FreePBX extension's SIP secret (``extPassword``), a device user's password, a
pre-shared key, in pending rows and in the applied and discarded history alike, so a
database dump or a backup carried them. The model's column type now seals every value
under a secret-named key on write and opens it on load (``app/core/staged_secrets.py``);
this revision seals the rows written before it, so an upgraded database holds no
plain-text staged secret either.

It uses the runtime's own seal (the credential key derived from ``SECRET_KEY``), as 014
did for the VoIP secrets, and is replay-safe: sealed values, Fernet tokens, ``***`` and
empty values are left alone, and a row is written only when sealing changes it. Only
the payload changes (``updated_at`` stays, the history keeps its times).

Downgrade opens them again: the code before this revision reads the payload as plain
JSONB and would send a sealed value to a device as the password. A value that cannot
be opened (the key changed) stays sealed; that older code has no refusal for it, so
discard such a change before downgrading.

Revision ID: 041_seal_staged_secrets
Revises: 040_camera_web_port
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

import sqlalchemy as sa

from alembic import context, op

revision: str = "041_seal_staged_secrets"
down_revision: str | Sequence[str] | None = "040_camera_web_port"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

_SCHEMA = "core"
_TABLE = "adapter_pending_changes"
_BATCH = 500
_NIL = "00000000-0000-0000-0000-000000000000"


def _rewrite(change: Callable[[Any], Any]) -> int:
    """Run ``change`` over every row's payload; write back the rows it changes."""
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left
        # as they were, and no later revision rewrites them (12-18 review).
        raise RuntimeError(
            "041 rewrites stored rows and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )
    bind = op.get_bind()
    if not sa.inspect(bind).has_table(_TABLE, schema=_SCHEMA):
        return 0
    select = sa.text(
        f"SELECT id::text, payload::text FROM {_SCHEMA}.{_TABLE} "
        "WHERE id > CAST(CAST(:after AS text) AS uuid) ORDER BY id LIMIT :n"
    )
    update = sa.text(
        f"UPDATE {_SCHEMA}.{_TABLE} SET payload = CAST(CAST(:payload AS text) AS jsonb) "
        "WHERE id = CAST(CAST(:id AS text) AS uuid)"
    )
    written = 0
    after = _NIL
    while True:
        rows = bind.execute(select, {"after": after, "n": _BATCH}).all()
        if not rows:
            return written
        for row_id, text in rows:
            payload = json.loads(text)
            changed = change(payload)
            if changed != payload:
                bind.execute(update, {"payload": json.dumps(changed), "id": row_id})
                written += 1
        after = rows[-1][0]


def upgrade() -> None:
    from app.core.staged_secrets import seal_secrets

    written = _rewrite(seal_secrets)
    logger.info("041: sealed the secrets of %d staged change(s)", written)


def downgrade() -> None:
    from app.core.staged_secrets import open_secrets

    written = _rewrite(open_secrets)
    logger.info("041: opened the sealed secrets of %d staged change(s)", written)
