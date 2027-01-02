# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Older VLAN records: the one-time stamp for the clear case (D4, decided 2026-12-11).

A VLAN page record saved by 26.11.x carries no mark of whether FreeSDN made the VLAN
on its controller. 26.11.x Distribute stored the id Omada answered even when Omada
said "already exists", so such a record shares its controller and id with the record
the controller sync imported, and an edit of it renamed the network that was there
before.

For each pair of live records with the same controller and id (exactly two), neither
marked yet (``app/services/vlan_records.py``), of which one holds what a sync stores
(the controller's own row in ``network_metadata``, naming that id) and the other holds
nothing: the other is marked "FreeSDN did not create it". Its edits stay in FreeSDN
until someone confirms the step "manage this VLAN". Every other case is left as it is:
three or more records, two a sync wrote, a sync's row whose metadata was refused
(stored as nothing), a pair already marked.

Of a pair a 26.11.x Distribute made twice (once created, once "already exists"), the
record the sync wrote last stays the one that edits the VLAN; both stand for a VLAN
FreeSDN made, so which one it is changes nothing on the controller.

The downgrade leaves the marks: they are FreeSDN's own keys, which a sync keeps, and
the release before reads them too (since 26.12.0).

Revision ID: 060_vlan_record_stamp
Revises: 059_automation_history_kept
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "060_vlan_record_stamp"
down_revision: str | Sequence[str] | None = "059_automation_history_kept"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SHARED = sa.text(
    """
    SELECT v.id, v.controller_id, v.external_id,
           jsonb_exists(v.network_metadata, 'freesdn_did_not_create')
               OR jsonb_exists(v.network_metadata, 'freesdn_created') AS marked,
           -- The id a sync derives: ``id``, else ``networkId``, else ``vlan_id``.
           COALESCE(
               COALESCE(
                   NULLIF(v.network_metadata->>'id', ''),
                   NULLIF(v.network_metadata->>'networkId', ''),
                   NULLIF(v.network_metadata->>'vlan_id', '')
               ) = v.external_id,
               false
           ) AS synced,
           COALESCE(v.network_metadata, '{}'::jsonb) = '{}'::jsonb AS empty
      FROM network.vlans v
      JOIN (
            SELECT controller_id, external_id
              FROM network.vlans
             WHERE deleted_at IS NULL
               AND controller_id IS NOT NULL
               AND external_id IS NOT NULL
             GROUP BY controller_id, external_id
            HAVING count(*) = 2
           ) shared
        ON shared.controller_id = v.controller_id AND shared.external_id = v.external_id
     WHERE v.deleted_at IS NULL
    """
)


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("vlans", schema="network"):
        return
    groups: dict[tuple[object, str], list[sa.Row]] = defaultdict(list)
    for row in bind.execute(_SHARED):
        groups[(row.controller_id, row.external_id)].append(row)
    stamp: list[object] = []
    for rows in groups.values():
        if any(row.marked for row in rows):
            continue
        synced = [row for row in rows if row.synced]
        empty = [row for row in rows if row.empty]
        if len(rows) == 2 and len(synced) == 1 and len(empty) == 1:
            stamp.append(empty[0].id)
    for record_id in stamp:
        bind.execute(
            sa.text(
                "UPDATE network.vlans SET network_metadata = "
                "COALESCE(network_metadata, '{}'::jsonb) "
                """|| '{"freesdn_did_not_create": true}'::jsonb """
                "WHERE id = :id"
            ),
            {"id": record_id},
        )


def downgrade() -> None:
    """The marks stay (see the module docstring)."""
