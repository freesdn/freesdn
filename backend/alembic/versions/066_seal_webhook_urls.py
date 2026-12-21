# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Seal the outbound webhooks' URLs.

For most receivers (Slack, Teams, Discord, n8n) a webhook's URL is the credential:
whoever has it can post. ``core.webhooks.url`` kept it as written, so a database dump
or backup carried it, and replies returned it whole (SORT row 93). The runtime seals a
URL when a webhook is saved and replies show only its scheme, host and port; this
revision widens the column to text (a sealed 2,048-character URL is about 2,800) and
seals the URLs saved before, with the runtime's own seal (``encrypt_field``, the field
key derived from ``SECRET_KEY``).

It is replay-safe: a value already sealed is left alone, and a row is written only
when sealing changes it.

Downgrade opens the sealed URLs again, since the code before this revision sends to
the stored value as it is; it stops, changing nothing, on a URL its key cannot open.
The column stays text (a URL longer than the old 512 would not fit back). It leaves a
check on the table that refuses a sealed URL, which this revision's upgrade takes
away again: an API of this revision still running wrote one after the downgrade,
and the older code could not open it (12-18).

Revision ID: 066_seal_webhook_urls
Revises: 065_automation_run_action_count
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "066_seal_webhook_urls"
down_revision: str | Sequence[str] | None = "065_automation_run_action_count"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

_SCHEMA = "core"
_TABLE = "webhooks"
_PREFIX = "fernet:"
#: Left by the downgrade, taken away by the upgrade: no sealed URL is written to a
#: table the code before this revision reads.
_OPEN_ONLY = "webhooks_url_open_066"
_ADD_CHECK = sa.text(
    f"ALTER TABLE {_SCHEMA}.{_TABLE} ADD CONSTRAINT {_OPEN_ONLY} "
    f"CHECK (left(url, {len(_PREFIX)}) <> '{_PREFIX}')"
)
_DROP_CHECK = sa.text(f"ALTER TABLE {_SCHEMA}.{_TABLE} DROP CONSTRAINT IF EXISTS {_OPEN_ONLY}")
_BATCH = 500
# The first page has no lower bound: one starting after the nil UUID skipped a row
# with that id (12-18 recheck, Low).
_FIRST = sa.text("SELECT id::text, url FROM core.webhooks ORDER BY id LIMIT :n")
_SELECT = sa.text(
    "SELECT id::text, url FROM core.webhooks "
    "WHERE id > CAST(CAST(:after AS text) AS uuid) ORDER BY id LIMIT :n"
)
_UPDATE = sa.text("UPDATE core.webhooks SET url = :url WHERE id = CAST(CAST(:id AS text) AS uuid)")


def _rows(bind: sa.Connection) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    after: str | None = None
    while True:
        if after is None:
            rows = bind.execute(_FIRST, {"n": _BATCH}).all()
        else:
            rows = bind.execute(_SELECT, {"after": after, "n": _BATCH}).all()
        if not rows:
            return out
        out.extend((row_id, url) for row_id, url in rows)
        after = rows[-1][0]


def upgrade() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left
        # as they were, and no later revision rewrites them (12-18 review).
        raise RuntimeError(
            "066 rewrites stored rows and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )
    if not sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA):
        return
    # The check a downgrade left goes first: the URLs below are sealed.
    op.get_bind().execute(_DROP_CHECK)
    op.alter_column(
        _TABLE,
        "url",
        type_=sa.Text(),
        existing_type=sa.String(512),
        existing_nullable=False,
        schema=_SCHEMA,
    )
    from app.core.security_utils import encrypt_field

    bind = op.get_bind()
    written = 0
    for row_id, url in _rows(bind):
        if url and not url.startswith(_PREFIX):
            bind.execute(_UPDATE, {"url": encrypt_field(url), "id": row_id})
            written += 1
    if written:
        logger.info("066: sealed core.webhooks.url in %d row(s)", written)


def downgrade() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with its values left
        # as they were, and no later revision rewrites them (12-18 review).
        raise RuntimeError(
            "066 rewrites stored rows and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )
    bind = op.get_bind()
    if not sa.inspect(bind).has_table(_TABLE, schema=_SCHEMA):
        return
    from app.core.security_utils import decrypt_field

    # Held until this revision commits: an admin's change made between the read and the
    # write by id was lost, and a webhook added meanwhile stayed sealed, unreadable by
    # the code before 066 (12-18 recheck). The upgrade's column change holds the table.
    # The strongest mode, taken first: the check added below needs it, and a lock
    # raised to it later can deadlock with a writer that read the table first.
    bind.execute(sa.text(f"LOCK TABLE {_SCHEMA}.{_TABLE} IN ACCESS EXCLUSIVE MODE"))
    opened: list[tuple[str, str]] = []
    for row_id, url in _rows(bind):
        if url and url.startswith(_PREFIX):
            try:
                opened.append((row_id, decrypt_field(url)))
            except Exception as exc:  # noqa: BLE001 - name the row, never the value
                raise RuntimeError(
                    f"066 downgrade: webhook {row_id} has a URL this SECRET_KEY cannot "
                    "open; nothing was changed. Run the downgrade with the key that "
                    "sealed it, or delete that webhook first."
                ) from exc
    for row_id, url in opened:
        bind.execute(_UPDATE, {"url": url, "id": row_id})
    # An API of this revision still running waits on the lock above with a sealed URL
    # to write. Let in once this commits, the older code could not open it: the check
    # refuses it (12-18). Dropped first, so a downgrade run again adds it once.
    bind.execute(_DROP_CHECK)
    bind.execute(_ADD_CHECK)
    if opened:
        logger.info("066 downgrade: opened core.webhooks.url in %d row(s)", len(opened))
