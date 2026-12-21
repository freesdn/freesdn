# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migrations 051 and 052 go down and up again cleanly (gate 05, a missing check).

051 adds ``events.alert_rules.enabled_at`` and ``owed_interval_seconds``; 052 adds
``core.notification_deliveries.retry_due_at`` and ``retry_payload`` with a partial
index on the due time. Each step of 050 -> 052 -> 050 -> 052 -> 051 -> 052 leaves
exactly its own columns and index, so an install that went back a version and up again
upgrades without a leftover. Runs the real Alembic CLI.
"""

from __future__ import annotations

import pytest
import sqlalchemy as sa

from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

BEFORE = "050_automation_runs"
ENABLED_AT = "051_alert_rule_enabled_at"
RETRY_INTENT = "052_notification_retry_intent"

_RULE_COLUMNS = {"enabled_at", "owed_interval_seconds"}
_DELIVERY_COLUMNS = {"retry_due_at", "retry_payload"}
_INDEX = "ix_notif_delivery_retry_due"


@pytest.fixture
def at_before(maintenance_engine):
    name = "freesdn_alert_retry_round_trip"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", BEFORE)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _state(engine: sa.Engine) -> tuple[set[str], set[str], dict[str, object] | None]:
    with engine.connect() as conn:
        inspector = sa.inspect(conn)
        rules = {c["name"] for c in inspector.get_columns("alert_rules", "events")}
        deliveries = {c["name"] for c in inspector.get_columns("notification_deliveries", "core")}
        indexes = {i["name"]: i for i in inspector.get_indexes("notification_deliveries", "core")}
    return rules & _RULE_COLUMNS, deliveries & _DELIVERY_COLUMNS, indexes.get(_INDEX)


def _assert_at(engine: sa.Engine, revision: str) -> None:
    rules, deliveries, index = _state(engine)
    assert rules == (_RULE_COLUMNS if revision != BEFORE else set()), revision
    assert deliveries == (_DELIVERY_COLUMNS if revision == RETRY_INTENT else set()), revision
    if revision == RETRY_INTENT:
        assert index is not None, revision
        assert index["column_names"] == ["retry_due_at"]
        where = (index.get("dialect_options") or {}).get("postgresql_where")
        assert where is not None and "retry_due_at IS NOT NULL" in str(where)
    else:
        assert index is None, revision


def test_both_migrations_go_down_and_up_again(at_before) -> None:
    engine, url = at_before
    _assert_at(engine, BEFORE)

    for step, revision in [
        ("upgrade", RETRY_INTENT),
        ("downgrade", BEFORE),
        ("upgrade", RETRY_INTENT),
        ("downgrade", ENABLED_AT),
        ("upgrade", RETRY_INTENT),
    ]:
        run_alembic(url, step, revision)
        _assert_at(engine, revision)


def test_a_delivery_is_kept_across_the_round_trip(at_before) -> None:
    """A delivery stored before 052 is kept by its downgrade (its pending retry then
    lives in the broker only, as before 052) and comes back with no retry recorded."""
    engine, url = at_before
    run_alembic(url, "upgrade", ENABLED_AT)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.notification_deliveries (id, channel, category, severity, "
                "success, status) VALUES (gen_random_uuid(), 'email', 'system', 'info', "
                "false, 'failed')"
            )
        )
    run_alembic(url, "upgrade", RETRY_INTENT)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "UPDATE core.notification_deliveries SET retry_due_at = now(), "
                "retry_payload = CAST(:payload AS jsonb)"
            ),
            {"payload": '{"to": "a@example.test"}'},
        )

    run_alembic(url, "downgrade", ENABLED_AT)
    run_alembic(url, "upgrade", RETRY_INTENT)

    with engine.connect() as conn:
        rows = conn.execute(
            sa.text("SELECT status, retry_due_at, retry_payload FROM core.notification_deliveries")
        ).all()
    assert [tuple(r) for r in rows] == [("failed", None, None)]
