# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 053: a camera health snapshot may say nothing of the camera's status.

A channel the recorder's status list did not report was stored as online, and the
camera and recorder SLAs counted it as uptime nobody saw (gate 08). The column takes
a null from 053; the downgrade stores such a row as online, as the code before it
did, and restores the NOT NULL. Runs the real Alembic CLI from 052.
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

REVISION = "054_camera_snapshot_unknown"
PREVIOUS = "053_adapter_change_groups"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_camera_snapshot_053"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _nullable(engine: sa.Engine) -> str:
    with engine.connect() as conn:
        return str(
            conn.scalar(
                sa.text(
                    "SELECT is_nullable FROM information_schema.columns "
                    "WHERE table_schema = 'cameras' AND table_name = 'camera_health_snapshots' "
                    "AND column_name = 'is_online'"
                )
            )
        )


def _snapshots(engine: sa.Engine, readings: list[bool]) -> list[object]:
    """One camera with a snapshot per reading, written at 052."""
    from app.modules.cameras.models import Camera

    with Session(engine) as db:
        org = Organization(name="Snapshot migration", slug=f"snap-mig-{uuid4().hex[:8]}")
        db.add(org)
        db.flush()
        site = Site(organization_id=org.id, name="Site", slug=f"snap-site-{uuid4().hex[:6]}")
        db.add(site)
        db.flush()
        camera = Camera(
            organization_id=org.id,
            site_id=site.id,
            name="lobby",
            ip_address="10.99.0.5",
            channel_id=1,
            status="online",
        )
        db.add(camera)
        db.flush()
        org_id, camera_id = org.id, camera.id
        db.commit()

    ids: list[object] = []
    with engine.begin() as conn:
        for online in readings:
            ids.append(uuid4())
            conn.execute(
                sa.text(
                    "INSERT INTO cameras.camera_health_snapshots "
                    "(id, organization_id, camera_id, captured_at, is_online) "
                    "VALUES (:id, :org, :camera, now(), :online)"
                ),
                {"id": ids[-1], "org": org_id, "camera": camera_id, "online": online},
            )
    return ids


def _status(engine: sa.Engine) -> dict[object, bool | None]:
    with engine.connect() as conn:
        rows = conn.execute(sa.text("SELECT id, is_online FROM cameras.camera_health_snapshots"))
        return {row.id: row.is_online for row in rows}


def test_a_snapshot_takes_an_unknown_status_and_keeps_its_readings(at_previous) -> None:
    engine, url = at_previous
    on, off = _snapshots(engine, [True, False])
    assert _nullable(engine) == "NO"

    run_alembic(url, "upgrade", REVISION)

    assert _nullable(engine) == "YES"
    assert _status(engine) == {on: True, off: False}
    with engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE cameras.camera_health_snapshots SET is_online = NULL WHERE id = :id"),
            {"id": off},
        )
    assert _status(engine)[off] is None


def test_the_downgrade_stores_an_unknown_status_as_online(at_previous) -> None:
    engine, url = at_previous
    on, off, unknown = _snapshots(engine, [True, False, True])
    run_alembic(url, "upgrade", REVISION)
    with engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE cameras.camera_health_snapshots SET is_online = NULL WHERE id = :id"),
            {"id": unknown},
        )

    run_alembic(url, "downgrade", PREVIOUS)

    assert _nullable(engine) == "NO"
    assert _status(engine) == {on: True, off: False, unknown: True}
