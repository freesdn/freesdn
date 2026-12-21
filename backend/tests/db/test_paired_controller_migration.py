# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 045: a controller row paired with a gateway follows it, password sealed.

The rows paired before 045 were copies taken once, with the gateway's password in
plain text; a gateway moved to another site left its row at the old one (fsdn-lab,
2026-12-09). Runs the real Alembic CLI from 044 with real rows.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import sqlalchemy as sa

from app.core.crypto import decrypt_credential, encrypt_dict, is_encrypted
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "045_paired_controller_sync"
PREVIOUS = "044_vlan_tag_reusable"

ORG, OLD_SITE, NEW_SITE = str(uuid4()), str(uuid4()), str(uuid4())
MOVED, GONE, LOCKED, PLAIN = str(uuid4()), str(uuid4()), str(uuid4()), str(uuid4())


def _site(conn: sa.Connection, site_id: str, slug: str) -> None:
    conn.execute(
        sa.text(
            "INSERT INTO core.sites (id, organization_id, name, slug, timezone, "
            "time_format, date_format, subnets, settings, is_active) VALUES "
            "(:id, :org, :slug, :slug, 'UTC', '24h', 'YYYY-MM-DD', '[]'::jsonb, "
            "'{}'::jsonb, true)"
        ),
        {"id": site_id, "org": ORG, "slug": slug},
    )


def _gateway(conn: sa.Connection, gw_id: str, credentials: dict, *, deleted: bool) -> None:
    conn.execute(
        sa.text(
            "INSERT INTO firewall.gateway_connections (id, org_id, site_id, name, vendor, "
            "host, port, verify_ssl, credentials, sync_enabled, sync_interval_seconds, "
            "sync_status, is_online, settings, created_at, updated_at, deleted_at) VALUES "
            "(:id, :org, :site, 'chr', 'mikrotik', '192.168.77.14', 80, false, "
            "CAST(:creds AS jsonb), false, 300, 'never', false, '{}'::jsonb, now(), now(), "
            "CASE WHEN :deleted THEN now() END)"
        ),
        {
            "id": gw_id,
            "org": ORG,
            "site": NEW_SITE,
            "creds": json.dumps(credentials),
            "deleted": deleted,
        },
    )


def _controller(conn: sa.Connection, ctrl_id: str) -> None:
    """A row as pairing made it before 045: the old site, the password in plain text."""
    conn.execute(
        sa.text(
            "INSERT INTO core.controllers (id, site_id, name, controller_type, host, port, "
            "use_ssl, verify_ssl, status, config, sync_enabled, sync_interval_seconds, "
            "is_active, created_at, updated_at) VALUES (:id, :site, 'old', 'mikrotik', "
            "'192.168.77.99', 443, true, false, 'unknown', CAST(:config AS jsonb), true, "
            "300, true, now(), now())"
        ),
        {
            "id": ctrl_id,
            "site": OLD_SITE,
            "config": json.dumps(
                {
                    "username": "freesdn-test",
                    "password": "old-plain",
                    "connection_mode": "local",
                    "kept": "yes",
                }
            ),
        },
    )


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_paired_045"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, is_active, settings) "
                    "VALUES (:id, 'Paired fixture', 'paired-fixture', true, '{}'::jsonb)"
                ),
                {"id": ORG},
            )
            _site(conn, OLD_SITE, "old-site")
            _site(conn, NEW_SITE, "new-site")
            login = encrypt_dict({"username": "freesdn-test", "password": "current"})
            _gateway(conn, MOVED, login, deleted=False)
            _gateway(conn, GONE, login, deleted=True)
            # A login the current key cannot open (the key changed since).
            _gateway(conn, LOCKED, {"_encrypted": "gAAAAA" + "x" * 120}, deleted=False)
            for ctrl_id in (MOVED, GONE, LOCKED, PLAIN):
                _controller(conn, ctrl_id)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _row(engine: sa.Engine, ctrl_id: str) -> sa.RowMapping:
    with engine.connect() as conn:
        return (
            conn.execute(
                sa.text(
                    "SELECT site_id::text AS site_id, host, port, use_ssl, config, deleted_at "
                    "FROM core.controllers WHERE id = CAST(:id AS uuid)"
                ),
                {"id": ctrl_id},
            )
            .mappings()
            .one()
        )


def test_paired_rows_follow_their_gateway_with_the_password_sealed(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)

    moved = _row(engine, MOVED)
    assert (moved["site_id"], moved["host"], moved["port"]) == (NEW_SITE, "192.168.77.14", 80)
    assert moved["use_ssl"] is False  # a MikroTik on port 80 speaks plain HTTP
    assert is_encrypted(moved["config"]["password"])
    assert decrypt_credential(moved["config"]["password"]) == "current"
    assert moved["config"]["kept"] == "yes"
    assert moved["deleted_at"] is None

    assert _row(engine, GONE)["deleted_at"] is not None

    locked = _row(engine, LOCKED)
    assert locked["site_id"] == OLD_SITE  # nothing else could be read from the gateway
    assert decrypt_credential(locked["config"]["password"]) == "old-plain"

    # A controller made the usual way (no gateway of the same id) is not touched.
    assert _row(engine, PLAIN)["config"]["password"] == "old-plain"


def test_the_downgrade_leaves_the_rows_readable(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    run_alembic(url, "downgrade", PREVIOUS)

    moved = _row(engine, MOVED)
    assert moved["site_id"] == NEW_SITE
    assert decrypt_credential(moved["config"]["password"]) == "current"
