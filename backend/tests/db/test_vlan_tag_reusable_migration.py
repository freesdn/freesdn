# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 044: a deleted canonical VLAN no longer holds its tag at the site.

A VLAN's delete is soft, but the tag was unique over every row, so it could never be
made again: the VLAN form and a template checked only live VLANs, then the insert hit
the constraint and answered 500 (fsdn-lab, 2026-12-09). Runs the real Alembic CLI
from 043 with real rows.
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

REVISION = "044_vlan_tag_reusable"
PREVIOUS = "043_audit_action_width"

ORG, SITE = str(uuid4()), str(uuid4())


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_vlan_tag_044"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, is_active, settings) "
                    "VALUES (:id, 'VLAN fixture', 'vlan-fixture', true, '{}'::jsonb)"
                ),
                {"id": ORG},
            )
            conn.execute(
                sa.text(
                    "INSERT INTO core.sites (id, organization_id, name, slug, timezone, "
                    "time_format, date_format, subnets, settings, is_active) VALUES "
                    "(:id, :org, 'VLAN site', 'vlan-site', 'UTC', '24h', 'YYYY-MM-DD', "
                    "'[]'::jsonb, '{}'::jsonb, true)"
                ),
                {"id": SITE, "org": ORG},
            )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _vlan(conn: sa.Connection, *, deleted: bool) -> None:
    conn.execute(
        sa.text(
            "INSERT INTO gateway.gw_canonical_vlans (id, organization_id, site_id, vlan_id, "
            "name, subnet, gateway_ip, dhcp_enabled, dhcp_lease_time, dhcp_dns_servers, "
            "purpose, management_state, external_ids, created_at, updated_at, deleted_at) "
            "VALUES (:id, :org, :site, 378, 'cams', '10.252.78.0/24', '10.252.78.1', true, "
            "86400, '[]'::jsonb, 'general', 'managed', '{}'::jsonb, now(), now(), "
            "CASE WHEN :deleted THEN now() END)"
        ),
        {"id": str(uuid4()), "org": ORG, "site": SITE, "deleted": deleted},
    )


def test_a_deleted_vlans_tag_is_made_again_once_and_only_once(at_previous) -> None:
    engine, url = at_previous
    with engine.begin() as conn:
        _vlan(conn, deleted=True)
    with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
        _vlan(conn, deleted=False)

    run_alembic(url, "upgrade", REVISION)

    with engine.begin() as conn:
        _vlan(conn, deleted=False)
    with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
        _vlan(conn, deleted=False)


def test_the_downgrade_refuses_while_a_tag_was_made_again(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    with engine.begin() as conn:
        _vlan(conn, deleted=True)
        _vlan(conn, deleted=False)

    refused = run_alembic(url, "downgrade", PREVIOUS, expect_success=False)

    assert refused.returncode != 0
    assert "Refusing downgrade" in refused.stderr


def test_the_downgrade_restores_the_constraint_when_it_can(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    with engine.begin() as conn:
        _vlan(conn, deleted=True)

    run_alembic(url, "downgrade", PREVIOUS)

    with engine.connect() as conn:
        kind = conn.scalar(
            sa.text("SELECT contype FROM pg_constraint WHERE conname = 'uq_gw_vlan_per_site'")
        )
    assert kind == "u"
