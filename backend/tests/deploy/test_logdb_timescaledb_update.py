# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""migrate_logdb moves an existing database to the image's TimescaleDB (SORT E59).

TimescaleDB 2.30.2 and older mark every scheduler job failed on PostgreSQL 18.7; the
image installs 2.30.3, which a database made by an older image reaches only through
ALTER EXTENSION UPDATE. TimescaleDB takes that only as the first command of a session,
so the update runs on a new driver connection of its own, to the LogDB server itself
(never PgBouncer), before the script opens any other session, and a failure is reported
without stopping the api's start. Sessions that loaded the old library fail their next
statement after it, so the update's session ends them (PgBouncer's pooled ones too).
"""

from __future__ import annotations

import contextlib
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

from scripts import migrate_logdb

DOCKERFILE = Path(__file__).resolve().parents[3] / "docker" / "Dockerfile.logdb"
URL = "postgresql+psycopg://freesdn:pw@pgbouncer-logdb:6432/freesdn_logs"


class _Cursor:
    def __init__(self, row):
        self._row = row

    def fetchone(self):
        return self._row


class _Connection:
    def __init__(self, server, params, row, fail, end_fail=None):
        self.server = server
        self._end_fail = end_fail
        self.params = params
        self.statements: list[str] = []
        self.closed = False
        self._row = row
        self._fail = fail

    def execute(self, sql):
        self.statements.append(sql)
        if self._fail and sql.startswith("ALTER"):
            raise RuntimeError(self._fail)
        if "pg_terminate_backend" in sql:
            if self._end_fail:
                raise RuntimeError(self._end_fail)
            return _Cursor((3,))
        return _Cursor(self._row)

    def close(self):
        self.closed = True


class _Dbapi:
    def __init__(self, server, row, fail, end_fail=None):
        self.end_fail = end_fail
        self.server = server
        self.row = row
        self.fail = fail
        self.connections: list[_Connection] = []

    def connect(self, **params):
        conn = _Connection(self.server, params, self.row, self.fail, self.end_fail)
        self.connections.append(conn)
        return conn


class _Dialect:
    def __init__(self, dbapi):
        self.loaded_dbapi = dbapi

    def create_connect_args(self, url):
        return [], {"host": url.host, "port": url.port, "dbname": url.database}


class _Engine:
    def __init__(self, row=("2.30.2", "2.30.3"), fail=None, end_fail=None):
        self.url = make_url(URL)
        self.dbapi = _Dbapi("logdb", row, fail, end_fail)
        self.dialect = _Dialect(self.dbapi)


@pytest.fixture(autouse=True)
def _server(monkeypatch):
    monkeypatch.setenv("LOGDB_SERVER", "logdb:5432")


@pytest.fixture(autouse=True)
def sleeps(monkeypatch):
    calls: list[float] = []
    monkeypatch.setattr(migrate_logdb.time, "sleep", calls.append)
    return calls


def test_an_older_extension_is_updated_alone_on_a_fresh_server_session(capsys, sleeps):
    engine = _Engine()
    migrate_logdb.update_timescaledb(engine)
    check, update = engine.dbapi.connections
    assert "pg_available_extensions" in check.statements[0]
    assert update.statements[0] == "ALTER EXTENSION timescaledb UPDATE"
    end = update.statements[1]
    assert len(update.statements) == 2 and "pg_terminate_backend(pid)" in end
    assert "datname = current_database()" in end and "pid <> pg_backend_pid()" in end
    assert "backend_type = 'client backend'" in end
    out = capsys.readouterr().out
    assert "updated from 2.30.2 to 2.30.3" in out and "Ended 3 session(s)" in out
    assert sleeps == [2]
    for conn in (check, update):
        assert conn.params["autocommit"] is True
        assert (conn.params["host"], conn.params["port"]) == ("logdb", 5432)
        assert conn.closed


@pytest.mark.parametrize(
    "row", [("2.30.3", "2.30.3"), (None, "2.30.3"), None, ("2.31.0", "2.30.3")]
)
def test_nothing_is_updated_when_current_absent_or_newer(row):
    engine = _Engine(row=row)
    migrate_logdb.update_timescaledb(engine)
    assert len(engine.dbapi.connections) == 1
    assert engine.dbapi.connections[0].closed


def test_without_logdb_server_the_url_names_the_server(monkeypatch):
    monkeypatch.delenv("LOGDB_SERVER")
    engine = _Engine()
    migrate_logdb.update_timescaledb(engine)
    assert {(c.params["host"], c.params["port"]) for c in engine.dbapi.connections} == {
        ("pgbouncer-logdb", 6432)
    }


def test_sessions_that_cannot_be_ended_are_reported_and_the_update_stands(capsys):
    engine = _Engine(end_fail="permission denied to terminate process")
    migrate_logdb.update_timescaledb(engine)
    captured = capsys.readouterr()
    assert "updated from 2.30.2 to 2.30.3" in captured.out
    assert "sessions on the old TimescaleDB were not ended" in captured.err
    assert "permission denied" in captured.err
    assert "was not updated" not in captured.err
    assert all(c.closed for c in engine.dbapi.connections)


def test_a_refused_update_is_reported_and_the_migration_goes_on(capsys):
    refusal = 'extension "timescaledb" cannot be updated after the old version has been loaded'
    engine = _Engine(fail=refusal + "\nHINT: Start a new session")
    migrate_logdb.update_timescaledb(engine)
    err = capsys.readouterr().err
    assert "WARNING: TimescaleDB was not updated" in err
    assert refusal in err and "HINT" not in err
    assert "ALTER EXTENSION timescaledb UPDATE" in err
    assert all(c.closed for c in engine.dbapi.connections)


def test_the_update_runs_before_the_migration_lock_opens_a_session(monkeypatch):
    order: list[str] = []
    monkeypatch.setenv("LOGDB_URL", URL)

    class _Stop(Exception):
        pass

    class _Disposable:
        def dispose(self):
            order.append("dispose")

    @contextlib.contextmanager
    def _lock(engine):
        order.append("lock")
        raise _Stop
        yield  # pragma: no cover

    monkeypatch.setattr(migrate_logdb, "create_engine", lambda _url: _Disposable())
    monkeypatch.setattr(migrate_logdb, "update_timescaledb", lambda _e: order.append("update"))
    monkeypatch.setattr(migrate_logdb, "migration_lock", _lock)
    with pytest.raises(_Stop):
        migrate_logdb.main()
    assert order == ["update", "lock", "dispose"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [("2.30.2", (2, 30, 2)), ("2.30.3-dev", (2, 30, 3)), ("2.31", (2, 31)), (None, ())],
)
def test_versions_compare_by_number(value, expected):
    assert migrate_logdb._version(value) == expected


def test_the_image_installs_2_30_3_last_and_keeps_the_older_restore_versions():
    text = DOCKERFILE.read_text(encoding="utf-8")
    tags = [
        line.split("/tags/")[1].split(".tar.gz")[0]
        for line in text.splitlines()
        if "timescaledb/archive/refs/tags/" in line
    ]
    assert tags == ["2.30.1", "2.30.2", "2.30.3"]
    copies = [line for line in text.splitlines() if line.startswith("COPY --from=timescale-")]
    assert copies[-1] == "COPY --from=timescale-current-builder /out/ /"
    pin = "fd25363d3c5dfb453aba7c5fe2ca1a5ea425d98da0fa4586f4c1e503e7b11c0a"
    assert f"ADD --checksum=sha256:{pin}" in text
