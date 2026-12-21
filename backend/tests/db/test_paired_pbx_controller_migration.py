# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 042 stops polling the controller rows paired with a PBX.

The row a staged PBX write creates for its FK carries no login, so the health check's
probe of it failed every few minutes and marked the PBX unreachable (lab, 2026-12-08).
Runs the real Alembic CLI from 041 and checks the paired rows stop being polled and lose
the false status, while a FreePBX controller an operator added is left alone.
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

REVISION = "042_paired_pbx_not_polled"
PREVIOUS = "041_seal_staged_secrets"

ORG, SITE = str(uuid4()), str(uuid4())
PAIRED_UNREACHABLE, PAIRED_UNKNOWN, OPERATOR = str(uuid4()), str(uuid4()), str(uuid4())
PAIRED = '{"paired_from": "voip.pbx"}'


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_paired_pbx_042"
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
            conn.execute(
                sa.text(
                    "INSERT INTO core.sites (id, organization_id, name, slug, timezone, "
                    "time_format, date_format, subnets, settings, is_active) VALUES "
                    "(:id, :org, 'Paired site', 'paired-site', 'UTC', '24h', 'YYYY-MM-DD', "
                    "'[]'::jsonb, '{}'::jsonb, true)"
                ),
                {"id": SITE, "org": ORG},
            )
            for row_id, status, error, config in (
                (PAIRED_UNREACHABLE, "unreachable", "FreePBXAuthError: web login", PAIRED),
                (PAIRED_UNKNOWN, "unknown", None, PAIRED),
                (OPERATOR, "unreachable", "FreePBXAuthError: web login", "{}"),
            ):
                conn.execute(
                    sa.text(
                        "INSERT INTO core.controllers (id, site_id, name, controller_type, "
                        "host, port, use_ssl, verify_ssl, status, last_error, config, "
                        "sync_enabled, sync_interval_seconds, is_active) VALUES (:id, :site, "
                        ":name, 'freepbx', '10.0.0.16', 443, true, true, :status, :error, "
                        "CAST(:config AS jsonb), true, 300, true)"
                    ),
                    {
                        "id": row_id,
                        "name": f"pbx-{row_id[:8]}",
                        "site": SITE,
                        "status": status,
                        "error": error,
                        "config": config,
                    },
                )
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _rows(engine: sa.Engine) -> dict[str, tuple[bool, str, str | None]]:
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT id::text, sync_enabled, status, last_error FROM core.controllers")
        ).all()
    return {row_id: (sync, status, error) for row_id, sync, status, error in rows}


def test_paired_pbx_rows_stop_being_polled(at_previous) -> None:
    engine, url = at_previous

    run_alembic(url, "upgrade", REVISION)

    rows = _rows(engine)
    assert rows[PAIRED_UNREACHABLE] == (False, "unknown", None)
    assert rows[PAIRED_UNKNOWN] == (False, "unknown", None)
    # A FreePBX controller an operator added (with its own login) is left alone.
    assert rows[OPERATOR] == (True, "unreachable", "FreePBXAuthError: web login")

    # Downgrade leaves them quiet; the upgrade can run again.
    run_alembic(url, "downgrade", PREVIOUS)
    assert _rows(engine)[PAIRED_UNREACHABLE] == (False, "unknown", None)
    run_alembic(url, "upgrade", REVISION)
    assert _rows(engine)[PAIRED_UNREACHABLE] == (False, "unknown", None)
