# SPDX-License-Identifier: AGPL-3.0-only
"""Raw SQL against a LogDB table runs on a LogDB session.

The four LogBase tables live in the LogDB, a separate PostgreSQL server on
every installed tier. The test suite points LOGDB_URL at the main database, so a
query sent through the main session passes here and fails on every real
install with "relation does not exist" (the tunnel health history did, and the
event list did before it).

Every function under ``app/`` whose SQL text names a LogDB table must take or
open a LogDB session; the tunnel health-history endpoint must query through it.
"""

from __future__ import annotations

import ast
import re
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

APP = Path(__file__).resolve().parents[2] / "app"
LOGDB_TABLE_SQL = re.compile(
    r"(?is)\b(?:from|into|update|join)\s+"
    r"(?:vpn\.vpn_health_checks|analytics\.metric_data|agents\.agent_heartbeats|events\.event_records)\b"
)
LOGDB_SESSION_MARKERS = ("logdb", "LogDB", "get_logdb")
#: Service methods that run on the session they are given. Every caller passes a
#: LogDB session (checked 2026-11-14: endpoints/analytics.py, modules/network/api.py,
#: tasks/analytics.py, endpoints/vpn.py, tasks/vpn.py; metric_window_totals and purge,
#: the helper inside purge_old_metrics, 2026-12-26: endpoints/analytics.py and
#: tasks/analytics.py). Adding a name here needs the same check of its callers.
SESSION_FROM_CALLER = frozenset(
    {
        "app/services/analytics.py:query_metrics",
        "app/services/analytics.py:get_latest_metric",
        "app/services/analytics.py:metric_window_totals",
        "app/services/analytics.py:purge",
        "app/services/analytics.py:purge_old_metrics",
        "app/services/vpn_integration.py:get_health_history",
        "app/services/vpn_integration.py:purge_old_health_checks",
    }
)


def _sql_strings(node: ast.AST) -> list[str]:
    return [
        child.value
        for child in ast.walk(node)
        if isinstance(child, ast.Constant)
        and isinstance(child.value, str)
        and LOGDB_TABLE_SQL.search(child.value)
    ]


def _offenders() -> list[str]:
    found: list[str] = []
    for path in sorted(APP.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if not LOGDB_TABLE_SQL.search(source):
            continue
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            # Only the innermost function that holds the SQL is judged.
            inner = [
                child
                for child in ast.walk(node)
                if child is not node and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            own_sql = [
                s for s in _sql_strings(node) if not any(s in _sql_strings(i) for i in inner)
            ]
            if not own_sql:
                continue
            rel = path.relative_to(APP.parent).as_posix()
            if f"{rel}:{node.name}" in SESSION_FROM_CALLER:
                continue
            text = ast.get_source_segment(source, node) or ""
            if not any(marker in text for marker in LOGDB_SESSION_MARKERS):
                found.append(f"{rel}:{node.lineno} {node.name}")
    return found


def test_every_function_querying_a_logdb_table_uses_a_logdb_session() -> None:
    assert _offenders() == []


async def test_tunnel_health_history_reads_the_logdb() -> None:
    from app.api.v1.endpoints import vpn_orchestration

    tunnel = SimpleNamespace(site_a_id=None, site_b_id=None)
    main = MagicMock()
    main.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=tunnel))
    )
    row = MagicMock(_mapping={"time": "t", "is_healthy": True})
    logdb = MagicMock()
    logdb.execute = AsyncMock(return_value=MagicMock(fetchall=MagicMock(return_value=[row])))
    user: Any = SimpleNamespace(
        organization_id=uuid.uuid4(), is_superuser=False, is_site_limited=False
    )
    vpn_orchestration_any: Any = vpn_orchestration
    original = vpn_orchestration_any._assert_tunnel_sites
    vpn_orchestration_any._assert_tunnel_sites = lambda *_a, **_k: None
    try:
        result = await vpn_orchestration.get_tunnel_health_history(
            tunnel_id=uuid.uuid4(), hours=24, limit=10, db=main, logdb=logdb, user=user
        )
    finally:
        vpn_orchestration_any._assert_tunnel_sites = original
    assert result == [{"time": "t", "is_healthy": True}]
    assert main.execute.await_count == 1  # the tunnel lookup only
    sql = str(logdb.execute.await_args.args[0])
    assert "vpn.vpn_health_checks" in sql


def _event_record_readers() -> set[str]:
    """EventService methods that query EventRecord, directly or through another."""
    from app.services import event_service

    tree = ast.parse(Path(event_service.__file__).read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "EventService")
    methods = {
        fn.name: fn for fn in cls.body if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    readers = {
        name
        for name, fn in methods.items()
        if any(isinstance(n, ast.Name) and n.id == "EventRecord" for n in ast.walk(fn))
    }
    while True:
        more = {
            name
            for name, fn in methods.items()
            if name not in readers
            and any(
                isinstance(n, ast.Attribute)
                and isinstance(n.value, ast.Name)
                and n.value.id == "self"
                and n.attr in readers
                for n in ast.walk(fn)
            )
        }
        if not more:
            return readers
        readers |= more


def test_every_event_route_reading_event_records_takes_a_logdb_session() -> None:
    """The ORM side of the rule above: ``POST /events/replay`` read EventRecord through
    the main session, a 500 ("relation does not exist") on every install (lab,
    2026-12-11), while the suite, whose LogDB is the main database, passed."""
    import inspect

    from fastapi.routing import APIRoute

    from app.api.v1.endpoints import events
    from app.db import get_logdb_session, get_session

    readers = _event_record_readers()
    assert {"get_events", "replay_and_publish"} <= readers
    checked, wrong = 0, []
    for route in events.router.routes:
        if not isinstance(route, APIRoute):
            continue
        source = inspect.getsource(route.endpoint)
        if not any(f"service.{name}(" in source for name in readers):
            continue
        checked += 1
        calls = {dep.call for dep in route.dependant.dependencies}
        if get_logdb_session not in calls or get_session in calls:
            wrong.append(f"{sorted(route.methods)} {route.path}")
    assert checked >= 5
    assert wrong == []


@pytest.mark.parametrize(
    "snippet", ["SELECT 1 FROM vpn.vpn_health_checks", "DELETE FROM events.event_records"]
)
def test_the_pattern_recognises_logdb_sql(snippet: str) -> None:
    assert LOGDB_TABLE_SQL.search(snippet)
