# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A change to several devices as one durable plan: ``core.adapter_change_groups``.

A change group (a site-to-site tunnel's two gateways, a VLAN on several controllers)
staged its rows one commit at a time and kept its progress only in the request: a
failure while staging the second row left the first pending for good, and a request
that stopped after the first device accepted left the rest pending with nothing to
say the group was cut short. The plan row is written with every member row in one
transaction and records the group's phase; the stale-change sweep uses it to account
for every member of a group whose request stopped, without undoing or retrying
anything. ``operation_key`` keeps a retried or redelivered task from running the
same operation twice.

A fresh database has the table from the models (001 builds them); the upgrade creates it
where it is missing. The downgrade drops it.

Revision ID: 053_adapter_change_groups
Revises: 052_notification_retry_intent
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from alembic import op

revision: str = "053_adapter_change_groups"
down_revision: str | Sequence[str] | None = "052_notification_retry_intent"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "adapter_change_groups"
_SCHEMA = "core"


#: Where each side of a tunnel pushed before 27.01 may be: the controller it was pushed
#: through (type, address and port, as ``side_identity`` writes it). A teardown removes a
#: side only from the hardware it was pushed to and refuses once the gateway points
#: elsewhere; a tunnel from before had no record, so a teardown after an address change
#: asked the new box, which truthfully had nothing. The hardware at the upgrade is the
#: best record there is. A side whose record holds no usable entry (a template's number,
#: null, an empty list, text of blanks only) gets one too: ``pushed_identities`` reads
#: only text with something besides the ASCII whitespace ``BLANK`` names, the same set
#: this regular expression knows.
_SET_PUSHED_TO = """
    UPDATE vpn.site_to_site_tunnels AS t
    SET config_{side} = coalesce(t.config_{side}, '{{}}'::jsonb) || jsonb_build_object(
        'pushed_to',
        jsonb_build_array(
            c.controller_type || '|' || lower(rtrim(trim(c.host), '.')) || '|' || c.port::text
        )
    )
"""
_NO_USABLE_RECORD = """
      AND NOT EXISTS (
        SELECT 1
        FROM jsonb_array_elements(
            CASE
                WHEN jsonb_typeof(coalesce(t.config_{side}, '{{}}'::jsonb) -> 'pushed_to')
                    = 'array'
                THEN coalesce(t.config_{side}, '{{}}'::jsonb) -> 'pushed_to'
                ELSE '[]'::jsonb
            END
        ) AS e(v)
        WHERE jsonb_typeof(e.v) = 'string' AND (e.v #>> '{{}}') ~ '[^ \\t\\n\\r\\f\\v]'
      )
"""

#: A gateway device with a controller of its own: that controller.
BACKFILL_PUSHED_TO = [
    (
        _SET_PUSHED_TO
        + """
    FROM devices.devices AS d
    JOIN core.controllers AS c ON c.id = d.controller_id
    WHERE d.id = t.gateway_{side}_device_id
      AND d.deleted_at IS NULL
      AND c.deleted_at IS NULL
"""
        + _NO_USABLE_RECORD
    ).format(side=side)
    for side in ("a", "b")
]

#: The device FreeSDN keeps for a firewall gateway (``gateway:<id>``, no controller of
#: its own): pushed through the controller row paired with that gateway (the gateway's
#: own id), as ``VPNOrchestrationService`` reaches it; dev builds pushed tunnels so from
#: 2026-12-09. The ``CASE`` reads an id only from an ``external_id`` that holds one.
BACKFILL_PUSHED_TO_PAIRED = [
    (
        _SET_PUSHED_TO
        + """
    FROM devices.devices AS d
    JOIN core.controllers AS c ON c.id = CASE
        WHEN d.external_id ~ '^gateway:[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{12}}$'
        THEN CAST(substring(d.external_id from 9) AS uuid)
    END
    JOIN firewall.gateway_connections AS g ON g.id = c.id
    WHERE d.id = t.gateway_{side}_device_id
      AND d.controller_id IS NULL
      AND d.deleted_at IS NULL
      AND c.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.org_id = t.organization_id
"""
        + _NO_USABLE_RECORD
    ).format(side=side)
    for side in ("a", "b")
]


def upgrade() -> None:
    for statement in BACKFILL_PUSHED_TO:
        op.execute(sa.text(statement))
    if sa.inspect(op.get_bind()).has_table("gateway_connections", schema="firewall"):
        for statement in BACKFILL_PUSHED_TO_PAIRED:
            op.execute(sa.text(statement))
    if sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA):
        return
    op.create_table(
        _TABLE,
        sa.Column("organization_id", UUID(as_uuid=True), nullable=False),
        sa.Column("phase", sa.String(length=32), nullable=False),
        sa.Column("member_count", sa.Integer(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("operation_key", sa.String(length=200), nullable=True),
        sa.Column("id", UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", UUID(as_uuid=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["core.organizations.id"],
            name="fk_adapter_change_groups_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_adapter_change_groups"),
        sa.UniqueConstraint("operation_key", name="uq_adapter_change_groups_operation_key"),
        schema=_SCHEMA,
    )
    op.create_index(
        "ix_adapter_change_groups_phase",
        _TABLE,
        ["phase", "updated_at"],
        schema=_SCHEMA,
    )


def downgrade() -> None:
    if sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA):
        op.drop_table(_TABLE, schema=_SCHEMA)
