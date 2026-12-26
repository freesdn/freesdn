# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 078: a gateway without a site keeps its rows, and counters are 64 bits.

The sync of a gateway that has no site failed on ``site_id`` (E1482), and one whose router
had counted more than 2,147,483,647 packets on a rule failed on ``hit_count`` (E1483).
Imported call records are looked up by (pbx_id, unique_id) (E1499), and a scan schedule
keeps who saved it last (E1374). Runs the real Alembic CLI from 077.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import sqlalchemy as sa

from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "078_router_state_without_site"
PREVIOUS = "077_provider_owner_check"
TABLES = {
    "gw_imported_firewall_rules",
    "gw_imported_nat_rules",
    "gw_imported_vpn_tunnels",
    "gw_imported_dhcp_leases",
    "gw_imported_interfaces",
}
MANY = 5_000_000_000


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_router_state_077"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _rule(engine: sa.Engine, name: str, *, site: object | None, hits: int) -> None:
    with engine.begin() as conn:
        # Only this table is looked at: the gateway and the site need not exist.
        conn.execute(sa.text("SET LOCAL session_replication_role = replica"))
        conn.execute(
            sa.text(
                "INSERT INTO gateway.gw_imported_firewall_rules (id, organization_id, site_id, "
                "device_id, external_id, name, rule_index, direction, action, protocol, source, "
                "destination, is_enabled, hit_count, last_synced_at, raw_data, created_at, "
                "updated_at) VALUES (:id, :org, :site, :device, :name, :name, 0, 'in', 'pass', "
                "'tcp', '{}'::jsonb, '{}'::jsonb, true, :hits, now(), '{}'::jsonb, now(), now())"
            ),
            {
                "id": uuid4(),
                "org": uuid4(),
                "site": site,
                "device": uuid4(),
                "name": name,
                "hits": hits,
            },
        )


def _hits(engine: sa.Engine) -> dict[str, int]:
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT name, hit_count FROM gateway.gw_imported_firewall_rules")
        ).all()
    return dict(rows)


def _need_a_site(engine: sa.Engine) -> set[str]:
    catalogue = sa.inspect(engine)
    return {
        table
        for table in TABLES
        for column in catalogue.get_columns(table, schema="gateway")
        if column["name"] == "site_id" and not column["nullable"]
    }


def _call_indexes(engine: sa.Engine) -> dict[str, list[str | None]]:
    return {
        str(index["name"]): index["column_names"]
        for index in sa.inspect(engine).get_indexes("call_logs", schema="voip")
    }


def _schedule_columns(engine: sa.Engine) -> set[str]:
    columns = sa.inspect(engine).get_columns("agent_schedules", schema="agents")
    return {str(column["name"]) for column in columns}


def test_078_there_and_back(at_previous):
    engine, url = at_previous
    assert _need_a_site(engine) == TABLES
    _rule(engine, "before", site=uuid4(), hits=7)

    run_alembic(url, "upgrade", REVISION)

    assert _need_a_site(engine) == set()
    assert "updated_by" in _schedule_columns(engine)
    assert _call_indexes(engine)["ix_call_logs_pbx_unique_id"] == ["pbx_id", "unique_id"]
    _rule(engine, "no site", site=None, hits=1)
    _rule(engine, "busy", site=uuid4(), hits=MANY)
    assert _hits(engine) == {"before": 7, "no site": 1, "busy": MANY}

    run_alembic(url, "downgrade", PREVIOUS)

    assert _need_a_site(engine) == TABLES
    assert "ix_call_logs_pbx_unique_id" not in _call_indexes(engine)
    assert "updated_by" not in _schedule_columns(engine)
    assert _hits(engine) == {"before": 7, "busy": 2_147_483_647}
