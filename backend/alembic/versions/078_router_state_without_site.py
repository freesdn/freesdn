# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Keep what a gateway without a site reports, and look call records up by their id.

* ``site_id`` of the five tables that copy a router's own state (firewall rules, NAT rules,
  VPN tunnels, DHCP leases, interfaces) may be empty: a gateway may have no site, and
  every sync of such a gateway failed on the first row (E1482).
* ``hit_count`` of a firewall rule is a 64-bit counter on the router; past 2,147,483,647
  the whole sync failed (E1483).
* ``voip.call_logs`` gets an index on (pbx_id, unique_id): each imported call record is
  looked up by it, and without one that read the whole table (E1499).
* ``agents.agent_schedules`` gets ``updated_by``, who saved a scan schedule last: its reply
  says when that person can no longer change it (E1374). Unknown for the ones there are,
  whose maker counts until they are saved again.

Downgrade: rows without a site are removed (the next sync writes them again after another
upgrade), a larger counter becomes the largest the old column holds, and who saved a
schedule last is forgotten.

Revision ID: 078_router_state_without_site
Revises: 077_provider_owner_check
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "078_router_state_without_site"
down_revision: str | Sequence[str] | None = "077_provider_owner_check"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCHEMA = "gateway"
_RULES = "gw_imported_firewall_rules"
_TABLES = (
    _RULES,
    "gw_imported_nat_rules",
    "gw_imported_vpn_tunnels",
    "gw_imported_dhcp_leases",
    "gw_imported_interfaces",
)
_CALLS = "call_logs"
_CALL_INDEX = "ix_call_logs_pbx_unique_id"
_INT_MAX = 2_147_483_647
_SCHEDULES = "agent_schedules"


def _has(table: str, schema: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(table, schema=schema)


def _call_index_exists() -> bool:
    indexes = sa.inspect(op.get_bind()).get_indexes(_CALLS, schema="voip")
    return any(index["name"] == _CALL_INDEX for index in indexes)


def _schedule_editor_exists() -> bool:
    columns = sa.inspect(op.get_bind()).get_columns(_SCHEDULES, schema="agents")
    return any(column["name"] == "updated_by" for column in columns)


def upgrade() -> None:
    for table in _TABLES:
        if _has(table, _SCHEMA):
            op.alter_column(table, "site_id", nullable=True, schema=_SCHEMA)
    if _has(_RULES, _SCHEMA):
        op.alter_column(
            _RULES,
            "hit_count",
            type_=sa.BigInteger(),
            existing_type=sa.Integer(),
            schema=_SCHEMA,
        )
    if _has(_CALLS, "voip") and not _call_index_exists():
        op.create_index(_CALL_INDEX, _CALLS, ["pbx_id", "unique_id"], schema="voip")
    if _has(_SCHEDULES, "agents") and not _schedule_editor_exists():
        op.add_column(_SCHEDULES, sa.Column("updated_by", sa.Uuid()), schema="agents")


def downgrade() -> None:
    if _has(_SCHEDULES, "agents") and _schedule_editor_exists():
        op.drop_column(_SCHEDULES, "updated_by", schema="agents")
    if _has(_CALLS, "voip") and _call_index_exists():
        op.drop_index(_CALL_INDEX, table_name=_CALLS, schema="voip")
    if _has(_RULES, _SCHEMA):
        op.alter_column(
            _RULES,
            "hit_count",
            type_=sa.Integer(),
            existing_type=sa.BigInteger(),
            postgresql_using=f"LEAST(hit_count, {_INT_MAX})::integer",
            schema=_SCHEMA,
        )
    for table in _TABLES:
        if _has(table, _SCHEMA):
            rows = sa.table(table, sa.column("site_id"), schema=_SCHEMA)
            op.execute(sa.delete(rows).where(rows.c.site_id.is_(None)))
            op.alter_column(table, "site_id", nullable=False, schema=_SCHEMA)
