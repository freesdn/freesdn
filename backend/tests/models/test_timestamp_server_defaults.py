# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A timestamp column's default is ``now()``, never the instant its table was made.

18 model columns declared ``server_default="now()"``, a quoted string. The DDL read
``DEFAULT 'now()'``, PostgreSQL converted the literal once at CREATE TABLE, and every
row that took the default got the table's creation time (lab, 2026-12-10: providers,
deliveries, the in-app outbox, dead letters, device health, a camera report). Real
PostgreSQL: the test database is built the way an install builds it (``create_all``).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import sqlalchemy as sa

BACKEND = Path(__file__).resolve().parents[2]
_FROZEN_SQL = r"^'[0-9]{4}-[0-9]{2}-[0-9]{2}"


def _migration() -> ModuleType:
    path = BACKEND / "alembic" / "versions" / "047_timestamp_defaults_now.py"
    spec = importlib.util.spec_from_file_location("migration_047_timestamp_defaults", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def _frozen(db_session) -> list[str]:
    rows = await db_session.execute(
        sa.text(
            "SELECT table_schema || '.' || table_name || '.' || column_name "
            "FROM information_schema.columns "
            "WHERE data_type LIKE 'timestamp%' AND column_default ~ :frozen ORDER BY 1"
        ),
        {"frozen": _FROZEN_SQL},
    )
    return list(rows.scalars())


async def _default(db_session, schema: str, table: str, column: str) -> str | None:
    return await db_session.scalar(
        sa.text(
            "SELECT column_default FROM information_schema.columns "
            "WHERE table_schema = :s AND table_name = :t AND column_name = :c"
        ),
        {"s": schema, "t": table, "c": column},
    )


async def test_no_timestamp_default_is_a_frozen_instant(db_session):
    assert await _frozen(db_session) == []


async def test_a_new_row_gets_the_time_it_was_written(db_session):
    """The same check through a row: a provider made now is stamped now (the
    transaction's ``now()``), not with the table's creation time."""
    from app.models.notification import NotificationProviderRecord

    row = NotificationProviderRecord(
        name="timestamp probe", provider_type="generic_webhook", channel="webhook"
    )
    db_session.add(row)
    await db_session.flush()
    await db_session.refresh(row)
    now = await db_session.scalar(sa.text("SELECT now()"))
    assert row.created_at == now
    assert row.updated_at == now


async def test_the_migration_resets_a_frozen_default_and_only_that(db_session):
    """An install made before the fix carries the frozen defaults; 047 resets them."""
    migration = _migration()
    await db_session.execute(
        sa.text(
            "ALTER TABLE devices.device_lifecycle_log ALTER COLUMN created_at "
            "SET DEFAULT '2026-08-28 08:19:01.630567+00'::timestamp with time zone"
        )
    )
    assert await _frozen(db_session) == ["devices.device_lifecycle_log.created_at"]

    def _reset(sync_session):
        return migration.reset_frozen_defaults(sync_session.connection())

    assert await db_session.run_sync(_reset) == ["devices.device_lifecycle_log.created_at"]
    assert await _default(db_session, "devices", "device_lifecycle_log", "created_at") == "now()"
    assert await _frozen(db_session) == []
    assert await db_session.run_sync(_reset) == []


def test_the_migration_names_real_model_columns_with_a_now_default():
    """A typo in 047's list would leave that column frozen on every upgraded install."""
    import importlib
    import pkgutil

    import app.main  # noqa: F401
    import app.models
    import app.modules
    from app.db.base import Base

    for _f, name, _p in pkgutil.iter_modules(app.models.__path__, "app.models."):
        importlib.import_module(name)
    for _f, mod, _p in pkgutil.iter_modules(app.modules.__path__, "app.modules."):
        try:
            importlib.import_module(f"{mod}.models")
        except ModuleNotFoundError:
            pass

    for schema, table, column in _migration().COLUMNS:
        found = Base.metadata.tables.get(f"{schema}.{table}")
        assert found is not None, f"{schema}.{table} is not a model table"
        default = found.columns[column].server_default
        assert default is not None
        assert not isinstance(default.arg, str), f"{schema}.{table}.{column}: {default.arg!r}"
        assert "now" in str(default.arg).lower(), f"{schema}.{table}.{column}"
