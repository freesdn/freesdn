# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Turn off the agent schedules saved with a cron the agent never runs.

Before 27.01 a schedule's cron was saved as typed. The agent skips one it cannot parse,
one firing more often than every five minutes and one naming no date that exists, and
only logged it, while the schedule list went on showing the schedule as active although
it never ran (R7, after B33). Since B33 a cron is checked on save with the agent's own
rules (``cron_problem`` in ``app/services/agent_schedule_contract.py``); this revision
turns off each stored schedule that is on and whose cron fails them, and logs its id
and why. Turning one on again saves its cron, which is checked then and refused with
the reason.

A row is written only while it is still on and still holds the cron that was judged:
an edit an older API made between the read and the write is left alone. It is
replay-safe: a schedule turned off is not read again. Downgrade changes nothing: a
schedule this revision turned off never ran, and the older code would not run it
either.

Revision ID: 072_unrunnable_schedules_off
Revises: 071_seal_channels_and_retries
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import context, op

revision: str = "072_unrunnable_schedules_off"
down_revision: str | Sequence[str] | None = "071_seal_channels_and_retries"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

logger = logging.getLogger("alembic.runtime.migration")

_SCHEMA = "agents"
_TABLE = "agent_schedules"


def _refuse_offline() -> None:
    if context.is_offline_mode():
        # Skipped, the SQL written out went past this revision with the schedules left
        # on, and no later revision judges them.
        raise RuntimeError(
            "072 judges stored crons and cannot be written out as SQL "
            "(alembic upgrade --sql); run it against the database"
        )


def _present(bind: sa.Connection) -> bool:
    return bool(sa.inspect(bind).has_table(_TABLE, schema=_SCHEMA))


def upgrade() -> None:
    _refuse_offline()
    bind = op.get_bind()
    if not _present(bind):
        return
    from app.services.agent_schedule_contract import cron_problem

    rows = bind.execute(
        sa.text(
            f"SELECT id, cron FROM {_SCHEMA}.{_TABLE} "
            "WHERE enabled IS TRUE AND deleted_at IS NULL ORDER BY id"
        )
    ).all()
    turned_off = 0
    for row_id, cron in rows:
        problem = cron_problem(str(cron or ""))
        if problem is None:
            continue
        written = bind.execute(
            sa.text(
                f"UPDATE {_SCHEMA}.{_TABLE} SET enabled = FALSE "
                "WHERE id = :id AND cron = :cron AND enabled IS TRUE"
            ),
            {"id": row_id, "cron": cron},
        )
        if written.rowcount:
            turned_off += 1
            logger.warning(
                "072: agent schedule %s turned off; no agent runs its cron (%s)",
                row_id,
                problem,
            )
    if turned_off:
        logger.info("072: turned off %d agent schedule(s) no agent runs", turned_off)


def downgrade() -> None:
    """Nothing to undo: a schedule turned off here never ran on an agent."""
