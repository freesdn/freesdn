# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A deleted canonical VLAN no longer holds its tag at the site.

A canonical VLAN's delete is soft, but ``uq_gw_vlan_per_site`` was a plain unique
constraint on (site_id, vlan_id), so a deleted VLAN kept its tag for ever: the VLAN
form and a template checked only live VLANs, then the insert hit the constraint and
answered 500 (fsdn-lab, 2026-12-09). It becomes a unique index over live rows only.

A database built from the current models already has the index; the upgrade then
changes nothing. The downgrade restores the plain constraint, and refuses while a tag
has been made again at a site after its earlier VLAN was deleted (the older schema
allows one row per tag and site, deleted or not).

Revision ID: 044_vlan_tag_reusable
Revises: 043_audit_action_width
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "044_vlan_tag_reusable"
down_revision: str | Sequence[str] | None = "043_audit_action_width"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "gateway.gw_canonical_vlans"


def _has_table() -> bool:
    return sa.inspect(op.get_bind()).has_table("gw_canonical_vlans", schema="gateway")


def upgrade() -> None:
    if not _has_table():
        return
    op.execute(f"ALTER TABLE {_TABLE} DROP CONSTRAINT IF EXISTS uq_gw_vlan_per_site")
    op.execute(
        f"CREATE UNIQUE INDEX IF NOT EXISTS uq_gw_vlan_per_site ON {_TABLE} "
        "(site_id, vlan_id) WHERE deleted_at IS NULL"
    )


def downgrade() -> None:
    if not _has_table():
        return
    reused = (
        op.get_bind()
        .execute(
            sa.text(
                f"SELECT EXISTS (SELECT 1 FROM {_TABLE} GROUP BY site_id, vlan_id "
                "HAVING count(*) > 1)"
            )
        )
        .scalar_one()
    )
    if reused:
        raise RuntimeError(
            "Refusing downgrade: a VLAN tag was made again at a site after its earlier "
            "VLAN was deleted, and the older schema allows one row per tag and site. "
            "Nothing was changed"
        )
    op.execute("DROP INDEX IF EXISTS gateway.uq_gw_vlan_per_site")
    op.execute(f"ALTER TABLE {_TABLE} ADD CONSTRAINT uq_gw_vlan_per_site UNIQUE (site_id, vlan_id)")
