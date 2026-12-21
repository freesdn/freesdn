# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""12-18 066's downgrade opens the sealed webhook URLs for the code before it,
under a lock on the table. An API of 066 still running met that lock with a sealed URL to
write, waited, and wrote it once the downgrade committed: the older code could not open
it. The downgrade now leaves a check that refuses a sealed URL; the upgrade drops it.

Runs the real Alembic CLI against a scratch database upgraded to 066, and once the
downgrade itself in this process with its transaction held open, so that a second
connection's write waits on its lock as the live API's did.
"""

from __future__ import annotations

import importlib.util
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import sqlalchemy as sa

from app.core.security_utils import decrypt_field, encrypt_field
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "066_seal_webhook_urls"
PREVIOUS = "065_automation_run_action_count"
VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"
CHECK = "webhooks_url_open_066"
BEFORE = "https://hooks.example.test/saved-before-the-downgrade"

_INSERT = sa.text(
    "INSERT INTO core.webhooks (id, name, url, event_types, enabled, "
    "verify_ssl, max_retries, retry_count, success_count, failure_count, "
    "created_at, updated_at) VALUES (:id, 'n8n', :url, "
    "CAST('[]' AS jsonb), true, true, 3, 0, 0, 0, now(), now())"
)


@pytest.fixture
def at_revision(maintenance_engine):
    name = "freesdn_webhook_writers_066"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", REVISION)
        with engine.begin() as conn:
            _insert(conn, encrypt_field(BEFORE))
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _insert(conn: sa.Connection, url: str) -> str:
    row_id = str(uuid4())
    conn.execute(_INSERT, {"id": row_id, "url": url})
    return row_id


def _stored(engine: sa.Engine) -> dict[str, str]:
    with engine.connect() as conn:
        rows = conn.execute(sa.text("SELECT id::text, url FROM core.webhooks")).all()
    return dict(rows)


def _revision() -> Any:
    spec = importlib.util.spec_from_file_location("seal_066_writers", VERSIONS / f"{REVISION}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _waits(engine: sa.Engine, outcome: dict[str, Any]) -> bool:
    """Does the writer's connection wait for a lock? Asked for at most 20 s."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and "error" not in outcome:
        with engine.connect() as conn:
            waiting = conn.execute(
                sa.text("SELECT count(*) FROM pg_locks WHERE pid = :pid AND NOT granted"),
                {"pid": outcome.get("pid")},
            ).scalar_one()
        if waiting:
            return True
        time.sleep(0.05)
    return False


def test_after_the_downgrade_a_sealed_url_is_refused_and_a_plain_one_is_not(
    at_revision,
) -> None:
    engine, url = at_revision
    run_alembic(url, "downgrade", PREVIOUS)

    with pytest.raises(sa.exc.IntegrityError, match=CHECK):
        with engine.begin() as conn:
            _insert(conn, encrypt_field("https://hooks.example.test/after-the-downgrade"))
    with engine.begin() as conn:
        plain = _insert(conn, "https://hooks.example.test/older-code")

    stored = _stored(engine)
    assert sorted(stored.values()) == sorted([BEFORE, "https://hooks.example.test/older-code"])

    run_alembic(url, "upgrade", REVISION)
    with engine.begin() as conn:
        sealed = _insert(conn, encrypt_field("https://hooks.example.test/after-the-upgrade"))
    stored = _stored(engine)
    assert all(value.startswith("fernet:") for value in stored.values())
    assert decrypt_field(stored[plain]) == "https://hooks.example.test/older-code"
    assert decrypt_field(stored[sealed]) == "https://hooks.example.test/after-the-upgrade"


def test_a_sealed_write_that_waited_on_the_downgrade_is_refused(
    at_revision, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, _url = at_revision
    revision = _revision()
    monkeypatch.setattr(revision, "context", SimpleNamespace(is_offline_mode=lambda: False))
    outcome: dict[str, Any] = {}
    connected = threading.Event()

    def write_sealed() -> None:
        try:
            with engine.begin() as conn:
                conn.execute(sa.text("SET LOCAL lock_timeout = '20s'"))
                outcome["pid"] = conn.execute(sa.text("SELECT pg_backend_pid()")).scalar_one()
                connected.set()
                _insert(conn, encrypt_field("https://hooks.example.test/waited-on-the-lock"))
        except Exception as exc:  # noqa: BLE001 - what it met is the assertion
            outcome["error"] = exc
        finally:
            connected.set()

    writer = threading.Thread(target=write_sealed, daemon=True)
    with engine.connect() as migration:
        with migration.begin():
            migration.execute(sa.text("SET LOCAL lock_timeout = '20s'"))
            monkeypatch.setattr(revision, "op", SimpleNamespace(get_bind=lambda: migration))
            revision.downgrade()
            migration.execute(
                sa.text("UPDATE alembic_version SET version_num = :v"), {"v": PREVIOUS}
            )
            writer.start()
            assert connected.wait(20)
            assert _waits(engine, outcome), "the write did not wait on the downgrade's lock"
        # The downgrade committed here; the write that waited goes on.
    writer.join(30)

    assert not writer.is_alive()
    assert isinstance(outcome.get("error"), sa.exc.IntegrityError), outcome
    assert CHECK in str(outcome["error"])
    assert list(_stored(engine).values()) == [BEFORE]
