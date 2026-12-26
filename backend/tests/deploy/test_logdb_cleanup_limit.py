# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The LogDB lets a clean-up decompress what it needs (E1412).

TimescaleDB stops a delete that decompresses more than 100,000 readings. On the lab's LogDB
a delete of old readings looked at every one of a compressed week and failed at the limit.
Real PostgreSQL without TimescaleDB: the setting is stored for the database all the same.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError

from app.core.config import settings
from scripts.migrate_logdb import _let_cleanups_reach_compressed_chunks

_LIMIT = "timescaledb.max_tuples_decompressed_per_dml_transaction"


def _engine() -> Any:
    return create_engine(str(settings.DATABASE_URL).replace("+asyncpg", "+psycopg"))


def test_every_new_session_has_no_limit() -> None:
    engine = _engine()
    try:
        _let_cleanups_reach_compressed_chunks(engine)
        _let_cleanups_reach_compressed_chunks(engine)  # at every start
        engine.dispose()
        with engine.connect() as conn:
            assert conn.scalar(text(f"SELECT current_setting('{_LIMIT}')")) == "0"
    finally:
        with engine.begin() as conn:
            name = conn.scalar(text("SELECT quote_ident(current_database())"))
            conn.execute(text(f"ALTER DATABASE {name} RESET {_LIMIT}"))
        engine.dispose()


def test_a_login_that_does_not_own_the_database_goes_on(
    capsys: pytest.CaptureFixture[str],
) -> None:
    engine = MagicMock()
    engine.begin.side_effect = ProgrammingError("ALTER DATABASE", {}, PermissionError("no owner"))
    _let_cleanups_reach_compressed_chunks(engine)
    assert "Clean-up limit not lifted (PermissionError)" in capsys.readouterr().out
