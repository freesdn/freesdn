# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 056: a deleted organization's notification providers go with it.

A provider with no organization is a platform provider, and platform sends pick one
by channel. With ``ON DELETE SET NULL`` a hard-deleted tenant's SMTP server became
the platform's (G11-10). From 056 the key cascades; the downgrade restores
``SET NULL``. Runs the real Alembic CLI from 055.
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

REVISION = "056_provider_org_cascade"
PREVIOUS = "055_alert_fingerprint_index"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_provider_cascade_055"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _tenant_with_provider(engine: sa.Engine) -> tuple[object, object]:
    with Session(engine) as db:
        org = Organization(name="Gone tenant", slug=f"gone-{uuid4().hex[:8]}")
        db.add(org)
        db.commit()
        org_id = org.id
    provider_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.notification_providers (id, organization_id, name, "
                "provider_type, channel, is_enabled, is_default, is_verified, config, "
                "rate_limit_per_hour, rate_limit_per_day, created_at, updated_at) VALUES "
                "(:id, :org, 'Tenant SMTP', 'smtp', 'email', true, true, true, '{}'::jsonb, "
                "0, 0, now(), now())"
            ),
            {"id": provider_id, "org": org_id},
        )
    return org_id, provider_id


def _delete(engine: sa.Engine, org_id: object) -> None:
    with engine.begin() as conn:
        conn.execute(sa.text("DELETE FROM core.organizations WHERE id = :id"), {"id": org_id})


def _platform_providers(engine: sa.Engine, provider_id: object) -> int:
    with engine.connect() as conn:
        return int(
            conn.scalar(
                sa.text(
                    "SELECT count(*) FROM core.notification_providers "
                    "WHERE id = :id AND organization_id IS NULL"
                ),
                {"id": provider_id},
            )
            or 0
        )


def _rows(engine: sa.Engine, provider_id: object) -> int:
    with engine.connect() as conn:
        return int(
            conn.scalar(
                sa.text("SELECT count(*) FROM core.notification_providers WHERE id = :id"),
                {"id": provider_id},
            )
            or 0
        )


def test_a_deleted_tenant_s_provider_goes_with_it_from_056(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    org_id, provider_id = _tenant_with_provider(engine)

    _delete(engine, org_id)

    assert _rows(engine, provider_id) == 0


def _platform_provider(engine: sa.Engine) -> object:
    provider_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.notification_providers (id, organization_id, name, "
                "provider_type, channel, is_enabled, is_default, is_verified, config, "
                "rate_limit_per_hour, rate_limit_per_day, created_at, updated_at) VALUES "
                "(:id, NULL, 'Platform SMTP', 'smtp', 'email', true, true, true, '{}'::jsonb, "
                "0, 0, now(), now())"
            ),
            {"id": provider_id},
        )
    return provider_id


def test_the_upgrade_keeps_the_providers_stored_before_it(at_previous) -> None:
    """rows written at 055 keep their owner through the
    upgrade; the tenant's then goes with its organization and the platform's stays."""
    engine, url = at_previous
    org_id, tenant_provider = _tenant_with_provider(engine)
    platform_provider = _platform_provider(engine)

    run_alembic(url, "upgrade", REVISION)
    assert (_rows(engine, tenant_provider), _platform_providers(engine, tenant_provider)) == (1, 0)
    assert _platform_providers(engine, platform_provider) == 1

    _delete(engine, org_id)

    assert _rows(engine, tenant_provider) == 0
    assert _platform_providers(engine, platform_provider) == 1


def test_before_056_the_provider_became_the_platform_s(at_previous) -> None:
    """The premise: at 055 the same delete leaves a platform provider behind."""
    engine, _url = at_previous
    org_id, provider_id = _tenant_with_provider(engine)

    _delete(engine, org_id)

    assert _platform_providers(engine, provider_id) == 1


def test_the_downgrade_restores_set_null(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    run_alembic(url, "downgrade", PREVIOUS)
    org_id, provider_id = _tenant_with_provider(engine)

    _delete(engine, org_id)

    assert _platform_providers(engine, provider_id) == 1
