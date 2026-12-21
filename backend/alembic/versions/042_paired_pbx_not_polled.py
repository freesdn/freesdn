# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Stop polling the controller rows paired with a PBX.

A staged PBX write needs a ``core.controllers`` row with the PBX's id (the FK of
``core.adapter_pending_changes.controller_id``), so the first one creates it
(``_auto_pair_controller_for_pbx``, ``config = {"paired_from": "voip.pbx"}``). Unlike a
firewall gateway's paired row, it carries no login: the PBX's own row does, and every
PBX client is built from that. The row was created with ``sync_enabled`` on, so the
controller health check probed it every few minutes, logged in to the PBX's web pages
with no credentials, marked it unreachable and raised a controller-unreachable event
(lab, 2026-12-08).

The service now creates the row with ``sync_enabled`` off; this revision turns it off
on the rows made before, and clears the ``unreachable`` status and error those probes
left (the row's status means nothing: the PBX's health is the PBX's own).

Downgrade leaves the rows as they are: the older code polls only rows with
``sync_enabled`` on, so these stay quiet there too.

Revision ID: 042_paired_pbx_not_polled
Revises: 041_seal_staged_secrets
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "042_paired_pbx_not_polled"
down_revision: str | Sequence[str] | None = "041_seal_staged_secrets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PAIRED = "controller_type = 'freepbx' AND config ->> 'paired_from' = 'voip.pbx'"


def upgrade() -> None:
    if not sa.inspect(op.get_bind()).has_table("controllers", schema="core"):
        return
    op.execute(
        "UPDATE core.controllers SET sync_enabled = false, "
        "status = CASE WHEN status = 'unreachable' THEN 'unknown' ELSE status END, "
        "last_error = CASE WHEN status = 'unreachable' THEN NULL ELSE last_error END "
        f"WHERE {_PAIRED}"
    )


def downgrade() -> None:
    pass
