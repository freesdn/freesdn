# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 059: a deleted automation rule's execution history is kept (G03-2).

The history's key to its rule becomes ``ON DELETE SET NULL`` (it was ``NOT NULL`` and
``ON DELETE CASCADE``), and each row keeps its rule's name, filled for the rows stored
before. The downgrade deletes the rows whose rule is gone and restores the old key.
Runs the real Alembic CLI from 058.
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

REVISION = "059_automation_history_kept"
PREVIOUS = "058_automation_runs_since"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_history_kept_058"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _seed(engine: sa.Engine) -> tuple[str, str, str]:
    org, rule, kept = str(uuid4()), str(uuid4()), str(uuid4())
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.organizations (id, name, slug, settings, is_active) "
                "VALUES (:id, 'History org', :slug, '{}'::jsonb, true)"
            ),
            {"id": org, "slug": "history-" + org[:8]},
        )
        conn.execute(
            sa.text(
                "INSERT INTO core.automation_rules (id, organization_id, name, trigger_type, "
                "trigger_config, actions, status, priority, cooldown_seconds, "
                "max_triggers_per_hour, trigger_count) VALUES (:id, :org, 'Reboot on loss', "
                "'manual', '{}'::jsonb, '[]'::jsonb, 'enabled', 0, 0, 0, 1)"
            ),
            {"id": rule, "org": org},
        )
        conn.execute(
            sa.text(
                "INSERT INTO core.automation_executions (id, rule_id, organization_id, "
                "triggered_at, actions_executed, success, duration_ms) "
                "VALUES (:id, :rule, :org, now(), '[]'::jsonb, true, 1.0)"
            ),
            {"id": kept, "rule": rule, "org": org},
        )
    return org, rule, kept


def _history(engine: sa.Engine, execution: str) -> sa.Row | None:
    with engine.connect() as conn:
        columns = {c["name"] for c in sa.inspect(conn).get_columns("automation_executions", "core")}
        name = "rule_name" if "rule_name" in columns else "NULL"
        return conn.execute(
            sa.text(
                f"SELECT rule_id, {name} AS rule_name FROM core.automation_executions "
                "WHERE id = :id"
            ),
            {"id": execution},
        ).first()


def _delete_rule(engine: sa.Engine, rule: str) -> None:
    with engine.begin() as conn:
        conn.execute(sa.text("DELETE FROM core.automation_rules WHERE id = :id"), {"id": rule})


def test_the_upgrade_keeps_history_with_the_rule_name(at_previous) -> None:
    engine, url = at_previous
    _org, rule, kept = _seed(engine)

    run_alembic(url, "upgrade", REVISION)

    before = _history(engine, kept)
    assert (str(before.rule_id), before.rule_name) == (rule, "Reboot on loss")
    _delete_rule(engine, rule)
    after = _history(engine, kept)
    assert (after.rule_id, after.rule_name) == (None, "Reboot on loss")


def test_the_downgrade_drops_the_history_of_deleted_rules(at_previous) -> None:
    engine, url = at_previous
    _org, rule, kept = _seed(engine)
    run_alembic(url, "upgrade", REVISION)
    _delete_rule(engine, rule)

    run_alembic(url, "downgrade", PREVIOUS)

    assert _history(engine, kept) is None
    with engine.connect() as conn:
        (rule_id,) = [
            c
            for c in sa.inspect(conn).get_columns("automation_executions", "core")
            if c["name"] == "rule_id"
        ]
    assert rule_id["nullable"] is False


def test_before_the_upgrade_a_deleted_rule_took_its_history(at_previous) -> None:
    engine, _url = at_previous
    _org, rule, kept = _seed(engine)

    _delete_rule(engine, rule)

    assert _history(engine, kept) is None
