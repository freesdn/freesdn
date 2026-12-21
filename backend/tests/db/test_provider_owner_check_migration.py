# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 077: every provider with no organization at the upgrade is marked.

A provider orphaned before 056 cannot be told from a real platform one, so each
provider with no organization gets ``owner_check_pending`` (SORT row 50); an
organization's provider does not. The downgrade drops the column. Runs the real
Alembic CLI from 076.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session

from app.models.core import Organization
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "077_provider_owner_check"
PREVIOUS = "076_distribution_owed_end"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_provider_owner_check_076"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _provider(engine: sa.Engine, org_id: object | None) -> object:
    provider_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.notification_providers (id, organization_id, name, "
                "provider_type, channel, is_enabled, is_default, is_verified, config, "
                "rate_limit_per_hour, rate_limit_per_day, created_at, updated_at) VALUES "
                "(:id, :org, 'SMTP', 'smtp', 'email', true, false, true, '{}'::jsonb, "
                "0, 0, now(), now())"
            ),
            {"id": provider_id, "org": org_id},
        )
    return provider_id


def _marks(engine: sa.Engine) -> dict[object, tuple[bool, bool]]:
    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT id, owner_check_pending, is_enabled FROM core.notification_providers")
        ).all()
    return {row[0]: (row[1], row[2]) for row in rows}


def _columns(engine: sa.Engine) -> set[str]:
    return {
        c["name"] for c in sa.inspect(engine).get_columns("notification_providers", schema="core")
    }


def test_077_marks_only_the_providers_with_no_organization(at_previous):
    engine, url = at_previous
    with Session(engine) as db:
        org = Organization(name="Live tenant", slug=f"live-{uuid4().hex[:8]}")
        db.add(org)
        db.commit()
        org_id = org.id
    orphan = _provider(engine, None)
    tenant = _provider(engine, org_id)

    run_alembic(url, "upgrade", REVISION)

    marks = _marks(engine)
    assert marks[orphan] == (True, True)
    assert marks[tenant] == (False, True)
    later = _provider(engine, None)
    assert _marks(engine)[later] == (False, True)


def test_077_downgrade_drops_the_mark(at_previous):
    engine, url = at_previous
    orphan = _provider(engine, None)
    run_alembic(url, "upgrade", REVISION)
    assert "owner_check_pending" in _columns(engine)

    run_alembic(url, "downgrade", PREVIOUS)

    assert "owner_check_pending" not in _columns(engine)
    with engine.connect() as conn:
        assert (
            conn.scalar(
                sa.text("SELECT count(*) FROM core.notification_providers WHERE id = :id"),
                {"id": orphan},
            )
            == 1
        )
