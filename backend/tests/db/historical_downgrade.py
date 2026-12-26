"""Keep historical downgrade coverage separate from irreversible audit history."""

import sqlalchemy as sa
from alembic.config import Config
from alembic.script import ScriptDirectory

from tests.db.conftest import BACKEND_ROOT, run_alembic

# This is an explicit historical contract, not the application's current head.
# Revisions 029/030 deliberately prevent destructive audit-history downgrades.
HISTORICAL_HEAD = "028_remote_write_history"


def _snapshot(engine):
    """Read all owned fixture tables and their column/constraint/index catalogues."""
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        tables = connection.execute(
            sa.text(
                "SELECT schemaname, tablename FROM pg_tables "
                "WHERE schemaname NOT IN ('pg_catalog','information_schema') "
                "ORDER BY schemaname, tablename"
            )
        ).all()
        data = {}
        for schema, name in tables:
            table = sa.table(name, schema=schema)
            # SQLAlchemy quotes database identifiers; no interpolated row SQL.
            statement = sa.select(sa.cast(sa.func.to_jsonb(table.table_valued()), sa.Text))
            data[f"{schema}.{name}"] = sorted(connection.scalars(statement))
        columns = connection.execute(
            sa.text(
                "SELECT table_schema, table_name, column_name, ordinal_position, "
                "data_type, udt_schema, udt_name, is_nullable, column_default "
                "FROM information_schema.columns "
                "WHERE table_schema NOT IN ('pg_catalog','information_schema') "
                "ORDER BY table_schema, table_name, ordinal_position"
            )
        ).all()
        constraints = connection.execute(
            sa.text(
                "SELECT n.nspname,c.relname,k.conname,k.contype,k.convalidated, "
                "pg_get_constraintdef(k.oid) FROM pg_constraint k "
                "JOIN pg_class c ON c.oid=k.conrelid "
                "JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname NOT IN ('pg_catalog','information_schema') "
                "ORDER BY n.nspname,c.relname,k.conname"
            )
        ).all()
        indexes = connection.execute(
            sa.text(
                "SELECT schemaname,tablename,indexname,indexdef FROM pg_indexes "
                "WHERE schemaname NOT IN ('pg_catalog','information_schema') "
                "ORDER BY schemaname,tablename,indexname"
            )
        ).all()
    return data, columns, constraints, indexes


# Columns later revisions add to or drop from tables that hold historical rows.
# Each row gains an added column with its default or loses a dropped one; every
# other value must be unchanged.
_ADDED_COLUMNS = {
    "core.sites": ("voip_zero_touch_provisioning",),  # 036
    "voip.phones": ("provisioning_open_until",),  # 035
    "firewall.gateway_connections": ("capabilities",),  # 038 drops it
    "cameras.evidence_archives": ("recorder_clock",),  # 039
    "cameras.cameras": ("web_port",),  # 040
    "events.alert_rules": ("enabled_at", "owed_interval_seconds"),  # 051
    "core.notification_deliveries": ("retry_due_at", "retry_payload"),  # 052
    "core.controllers": ("reach_revision",),  # 057
    "core.notification_providers": ("owner_check_pending",),  # 077
    "agents.agent_schedules": ("updated_by",),  # 078
    "devices.devices": (
        "cpu_measured_at",
        "memory_measured_at",
        "temperature_measured_at",
        "uptime_measured_at",
    ),  # 068
}


def _without_added_columns(name, rows):
    added = _ADDED_COLUMNS.get(name)
    if not added:
        return rows
    import json

    kept = []
    for row in rows:
        item = json.loads(row)
        for column in added:
            item.pop(column, None)
        kept.append(json.dumps(item, sort_keys=True))
    # Both sides go through this, so the comparison is of values, not of
    # PostgreSQL's text formatting.
    return sorted(kept)


def require_current_audit_protection(url, engine, target, record_property):
    """After legacy assertions, qualify the real CLI head upgrade/refusal too."""
    run_alembic(url, "upgrade", HISTORICAL_HEAD)
    historical = _snapshot(engine)[0]
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    head = ScriptDirectory.from_config(config).get_current_head()
    assert head == "078_router_state_without_site"
    run_alembic(url, "upgrade", "head")
    before = _snapshot(engine)
    for name, rows in historical.items():
        if name != "public.alembic_version":
            assert _without_added_columns(name, before[0][name]) == _without_added_columns(
                name, rows
            ), name
    assert set(before[0]) - set(historical) == {
        "audit.audit_chain_state",
        # 031: network device configuration backup (targets + encrypted snapshots).
        "backup.device_config_targets",
        "backup.device_config_snapshots",
        # 033: installation-wide settings (the Settings read-only switch).
        "core.platform_settings",
        # 049: a scheduled backup's occurrences, one per due time.
        "backup.backup_schedule_occurrences",
        # 053: a change to several devices as one durable plan.
        "core.adapter_change_groups",
        # 050: an automation rule's run for one event, recorded as it goes.
        "core.automation_runs",
        # 064: a run's outcome, written apart from its run (SORT G03-6).
        "core.automation_run_results",
    }
    with engine.connect() as connection:
        assert connection.scalar(sa.text("SELECT version_num FROM alembic_version")) == head
    refused = run_alembic(url, "downgrade", target, expect_success=False)
    assert refused.returncode != 0
    assert (
        "Refusing downgrade that discards audit retention state and owner snapshots"
        in refused.stderr
    )
    assert _snapshot(engine) == before
    record_property("historical_downgrade_revision", HISTORICAL_HEAD)
    record_property("separate_current_audit_head", head)
    record_property("head_upgrade_preserved_all_historical_table_rows", True)
    record_property("head_downgrade_refused_and_all_rows_schema_preserved", True)
    record_property("head_snapshot_table_count", len(before[0]))
