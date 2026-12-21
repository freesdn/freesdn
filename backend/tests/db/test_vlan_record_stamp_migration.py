# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 060: older VLAN records, the one-time stamp for the clear case (D4).

Of two live records with one controller and one id, none marked, of which exactly one
holds what a sync stores, the other is marked "FreeSDN did not create it". Every other
case is left. The downgrade leaves the marks. Runs the real Alembic CLI from 059.
"""

from __future__ import annotations

import json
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

REVISION = "060_vlan_record_stamp"
PREVIOUS = "059_automation_history_kept"
MARK = "freesdn_did_not_create"
SYNCED = {"id": "net-30", "name": "Cameras", "vlan_id": 30}


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_vlan_stamp_059"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _controller(engine: sa.Engine) -> tuple[object, object]:
    with Session(engine) as db:
        org = Organization(name="VLAN stamp", slug=f"vstamp-{uuid4().hex[:8]}")
        db.add(org)
        db.flush()
        site = Site(organization_id=org.id, name="Site", slug=f"vstamp-site-{uuid4().hex[:6]}")
        db.add(site)
        db.flush()
        site_id = site.id
        db.commit()
    controller_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.controllers (id, site_id, name, controller_type, host, port, "
                "use_ssl, verify_ssl, status, config, sync_enabled, sync_interval_seconds, "
                "is_active, created_at, updated_at) VALUES (:id, :site, 'c', 'omada', "
                "'192.0.2.40', 443, true, false, 'unknown', '{}'::jsonb, true, 300, true, "
                "now(), now())"
            ),
            {"id": controller_id, "site": site_id},
        )
    return controller_id, site_id


def _vlan(engine, ctrl, site, external_id, meta, *, deleted=False) -> object:
    record_id = uuid4()
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO network.vlans (id, controller_id, site_id, external_id, name, "
                "vlan_id, dhcp_enabled, is_active, network_metadata, created_at, updated_at, "
                "deleted_at) VALUES (:id, :ctrl, :site, :ext, 'cameras', 30, false, true, "
                "CAST(:meta AS jsonb), now(), now(), CASE WHEN :deleted THEN now() END)"
            ),
            {
                "id": record_id,
                "ctrl": ctrl,
                "site": site,
                "ext": external_id,
                "meta": json.dumps(meta),
                "deleted": deleted,
            },
        )
    return record_id


def _meta(engine, record_id) -> dict:
    with engine.connect() as conn:
        value = conn.scalar(
            sa.text("SELECT network_metadata FROM network.vlans WHERE id = :id"),
            {"id": record_id},
        )
    return value if isinstance(value, dict) else json.loads(value)


def test_the_clear_case_is_stamped_and_the_rest_left(at_previous) -> None:
    engine, url = at_previous
    ctrl, site = _controller(engine)
    # The clear case: a sync's record and a 26.11.x Distribute record with its id.
    synced = _vlan(engine, ctrl, site, "net-30", SYNCED)
    distributed = _vlan(engine, ctrl, site, "net-30", {})
    # Both hold what a sync stores: no telling which is which.
    both_a = _vlan(engine, ctrl, site, "net-40", SYNCED)
    both_b = _vlan(engine, ctrl, site, "net-40", SYNCED)
    # Neither does.
    none_a = _vlan(engine, ctrl, site, "net-50", {})
    none_b = _vlan(engine, ctrl, site, "net-50", {})
    # One is marked already (26.12.0 or later).
    marked = _vlan(engine, ctrl, site, "net-60", {"freesdn_created": True})
    unmarked = _vlan(engine, ctrl, site, "net-60", {})
    # The other one is deleted: one live record, no pair.
    alone = _vlan(engine, ctrl, site, "net-70", {})
    _vlan(engine, ctrl, site, "net-70", SYNCED, deleted=True)
    # Three records: which one stands for the VLAN is not clear.
    trio = [
        _vlan(engine, ctrl, site, "net-30b", {**SYNCED, "id": "net-30b"}),
        _vlan(engine, ctrl, site, "net-30b", {}),
        _vlan(engine, ctrl, site, "net-30b", {}),
    ]
    # Metadata that does not name the record's id is no proof a sync wrote it.
    other_row = _vlan(engine, ctrl, site, "net-80", {"id": "net-81", "name": "x"})
    other_pair = _vlan(engine, ctrl, site, "net-80", {})
    # A sync derives the id from ``id`` first: this row stands for "net-81", not "30".
    second_field = _vlan(engine, ctrl, site, "30", {"id": "net-81", "vlan_id": 30})
    second_pair = _vlan(engine, ctrl, site, "30", {})

    run_alembic(url, "upgrade", REVISION)

    assert _meta(engine, distributed) == {MARK: True}
    assert _meta(engine, synced) == SYNCED
    for left in (both_a, both_b):
        assert _meta(engine, left) == SYNCED
    for left in (none_a, none_b, unmarked, alone, *trio[1:], other_pair, second_pair):
        assert _meta(engine, left) == {}
    assert _meta(engine, trio[0]) == {**SYNCED, "id": "net-30b"}
    assert _meta(engine, other_row) == {"id": "net-81", "name": "x"}
    assert _meta(engine, second_field) == {"id": "net-81", "vlan_id": 30}
    assert _meta(engine, marked) == {"freesdn_created": True}

    run_alembic(url, "downgrade", PREVIOUS)
    assert _meta(engine, distributed) == {MARK: True}
