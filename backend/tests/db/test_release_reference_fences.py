# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A fresh install carries revision 027's release reference fences, and 075 adds them
to a database stamped past 027 without them (SORT E57).

``scripts/migrate.py`` builds a fresh database with ``create_all`` and stamps the head.
027's three functions and four triggers are deliberately not attached to the models,
so a fresh install never had them: the runtime refused every agent release delivery,
binary check and cleanup, and the API logged "Release reference startup unavailable"
at each start (fsdn-lab, 2026-12-19). Real PostgreSQL, real startup and Alembic CLI.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterator

import pytest
import sqlalchemy as sa
from sqlalchemy import text

from app.services.agent_release_reference_validation import (
    validate_release_reference_installation,
)
from tests.db.conftest import (
    BACKEND_ROOT,
    configured_url,
    drop_scratch_database,
    make_scratch_database,
    run_alembic,
    scratch_engine,
)

PREVIOUS = "074_seal_provider_headers"
REPAIR = "075_release_reference_fences"

_DROP_TRIGGERS = (
    "DROP TRIGGER operation_reference_deferred ON agents.agent_release_operations",
    "DROP TRIGGER operation_reference_writer_fence ON agents.agent_release_operations",
    "DROP TRIGGER release_reference_deferred ON agents.agent_releases",
    "DROP TRIGGER release_reference_writer_fence ON agents.agent_releases",
)
_DROP_FUNCTIONS = (
    "DROP FUNCTION agents.check_release_references()",
    "DROP FUNCTION agents.assert_release_reference(uuid)",
    "DROP FUNCTION agents.lock_release_references()",
)


@pytest.fixture
def scratch(maintenance_engine: sa.Engine, request) -> Iterator[tuple]:
    name = "relref_" + request.node.name[-24:].strip("_[]").replace("-", "_")
    url = make_scratch_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        yield url, engine
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _startup(url) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "scripts/migrate.py"],
        cwd=BACKEND_ROOT,
        env={**os.environ, "DATABASE_URL": url.render_as_string(hide_password=False)},
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
    )


def _validate(engine: sa.Engine) -> None:
    """As the runtime checks before a delivery: both tables held, then the fences."""
    with engine.begin() as conn:
        conn.execute(
            text("LOCK TABLE agents.agent_release_operations, agents.agent_releases IN SHARE MODE")
        )
        validate_release_reference_installation(conn)


def _revision(engine: sa.Engine) -> list[str]:
    with engine.connect() as conn:
        return list(conn.execute(text("SELECT version_num FROM public.alembic_version")).scalars())


def _guards(engine: sa.Engine) -> tuple[list[tuple], list[tuple]]:
    """Every function and trigger of the application's schemas (extensions left out)."""
    with engine.connect() as conn:
        functions = conn.execute(
            text(
                "SELECT n.nspname, p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid), "
                "md5(p.prosrc), p.oid "
                "FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace "
                "WHERE n.nspname NOT IN ('pg_catalog','information_schema') "
                "AND left(n.nspname,3)<>'pg_' "
                "AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d "
                "WHERE d.objid=p.oid AND d.deptype='e') ORDER BY 1,2,3"
            )
        ).all()
        triggers = conn.execute(
            text(
                "SELECT n.nspname, c.relname, t.tgname, t.tgtype, t.tgenabled::text, "
                "t.tgdeferrable, t.tginitdeferred, pf.proname, t.oid "
                "FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid "
                "JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace "
                "JOIN pg_catalog.pg_proc pf ON pf.oid=t.tgfoid "
                "WHERE NOT t.tgisinternal ORDER BY 1,2,3"
            )
        ).all()
    return [tuple(r) for r in functions], [tuple(r) for r in triggers]


def _without_oids(guards: tuple[list[tuple], list[tuple]]) -> tuple[list[tuple], list[tuple]]:
    return [r[:-1] for r in guards[0]], [r[:-1] for r in guards[1]]


def _at_previous(url, engine: sa.Engine, drops: tuple[str, ...]) -> None:
    run_alembic(url, "upgrade", PREVIOUS)
    with engine.begin() as conn:
        for statement in drops:
            conn.execute(text(statement))


def test_a_fresh_install_carries_the_release_reference_fences(scratch) -> None:
    url, engine = scratch

    started = _startup(url)

    assert started.returncode == 0, started.stderr[-2000:]
    _validate(engine)


def test_a_fresh_install_has_the_same_guards_as_an_upgraded_one(
    scratch, maintenance_engine: sa.Engine
) -> None:
    url, engine = scratch
    assert _startup(url).returncode == 0
    chain_name = "relref_chain_guards"
    chain_url = make_scratch_database(maintenance_engine, chain_name)
    chain = scratch_engine(chain_url)
    try:
        run_alembic(chain_url, "upgrade", "head")
        fresh_guards, chain_guards = _without_oids(_guards(engine)), _without_oids(_guards(chain))
    finally:
        chain.dispose()
        drop_scratch_database(maintenance_engine, chain_name)

    assert fresh_guards[0] == chain_guards[0]
    assert fresh_guards[1] == chain_guards[1]


def test_075_installs_the_fences_a_fresh_install_left_out(scratch) -> None:
    url, engine = scratch
    _at_previous(url, engine, _DROP_TRIGGERS + _DROP_FUNCTIONS)
    with pytest.raises(RuntimeError, match="differ from frozen definitions"):
        _validate(engine)

    # To 075 itself: a later migration on top moves head past it.
    run_alembic(url, "upgrade", REPAIR)

    assert _revision(engine) == [REPAIR]
    _validate(engine)


def test_075_refuses_a_partial_install_and_changes_nothing(scratch) -> None:
    url, engine = scratch
    _at_previous(url, engine, _DROP_TRIGGERS[:2])
    before = _guards(engine)

    result = run_alembic(url, "upgrade", "head", expect_success=False)

    assert result.returncode != 0
    assert "Release reference triggers differ from frozen definitions" in result.stderr
    assert _revision(engine) == [PREVIOUS]
    assert _guards(engine) == before


def test_075_refuses_to_be_written_out_as_sql() -> None:
    result = run_alembic(
        configured_url(), "upgrade", f"{PREVIOUS}:{REPAIR}", "--sql", expect_success=False
    )

    assert result.returncode != 0
    assert "Release reference repair requires online PostgreSQL inspection" in result.stderr


def test_075_leaves_fences_that_027_installed_as_they_are(scratch) -> None:
    url, engine = scratch
    _at_previous(url, engine, ())
    before = _guards(engine)

    run_alembic(url, "upgrade", REPAIR)

    assert _revision(engine) == [REPAIR]
    assert _guards(engine) == before
    _validate(engine)
