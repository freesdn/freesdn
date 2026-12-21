# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 057: a controller counts the changes to how it is reached (US-2).

The upgrade adds ``core.controllers.reach_revision`` (0 for a row stored
before). The downgrade drops it. Runs the real Alembic CLI from 056.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session

from app.models.core import Organization, Site
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "057_controller_reach_revision"
PREVIOUS = "056_provider_org_cascade"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_reach_revision_056"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _has_column(engine: sa.Engine) -> bool:
    with engine.connect() as conn:
        return bool(
            conn.scalar(
                sa.text(
                    "SELECT count(*) FROM information_schema.columns WHERE table_schema = "
                    "'core' AND table_name = 'controllers' AND column_name = 'reach_revision'"
                )
            )
        )


def _controller(engine: sa.Engine) -> object:
    with Session(engine) as db:
        org = Organization(name="Reach migration", slug=f"reach-{uuid4().hex[:8]}")
        db.add(org)
        db.flush()
        site = Site(organization_id=org.id, name="Site", slug=f"reach-site-{uuid4().hex[:6]}")
        db.add(site)
        db.flush()
        org_id, site_id = org.id, site.id
        db.commit()
    controller_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.controllers (id, site_id, name, controller_type, host, port, "
                "use_ssl, verify_ssl, status, config, sync_enabled, sync_interval_seconds, "
                "is_active, created_at, updated_at) VALUES (:id, :site, 'c', 'unifi', "
                "'192.0.2.20', 443, true, false, 'unknown', '{}'::jsonb, true, 300, true, "
                "now(), now())"
            ),
            {"id": controller_id, "site": site_id},
        )
    assert org_id is not None
    return controller_id


def test_the_upgrade_adds_the_column_zero_for_stored_rows_and_the_downgrade_drops_it(
    at_previous,
) -> None:
    engine, url = at_previous
    controller_id = _controller(engine)
    assert not _has_column(engine)

    run_alembic(url, "upgrade", REVISION)
    assert _has_column(engine)
    with engine.connect() as conn:
        stamped = conn.scalar(
            sa.text("SELECT reach_revision FROM core.controllers WHERE id = :id"),
            {"id": controller_id},
        )
    assert stamped == 0

    run_alembic(url, "downgrade", PREVIOUS)
    assert not _has_column(engine)
