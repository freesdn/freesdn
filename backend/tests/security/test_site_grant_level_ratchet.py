# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Ratchet: a site grant is checked through ``app.core.site_access``.

``CurrentUser.can_access_site`` asks only whether a site was granted; a ``read`` grant
passed it, and its holder changed whatever a route reached through it (S3, from the
full-project security review). ``assert_can_access_site`` and ``can_reach_site`` also
hold the grant to the level the request needs (``request_need_var``). Every other direct
call is listed here, reviewed: each sits on a read path, or its route checks the level
itself. A new one fails: use ``assert_can_access_site`` (or ``can_reach_site`` where the
route answers with its own error).
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"

# (file under app/, enclosing function): why the direct call is enough there.
REVIEWED = {
    # The grant tests themselves.
    ("core/site_access.py", "assert_can_access_site"): "the level is checked after it",
    ("core/site_access.py", "can_reach_site"): "the level is checked beside it",
    # An export's sites, for the export list, its counts, one export and its download
    # (all GET routes).
    ("api/v1/endpoints/data.py", "_export_visible_to"): "read routes only",
    ("api/v1/endpoints/devices.py", "get_device"): "a GET route",
    # The controller lookup every UniFi controller route takes: the level is asserted
    # right after it (assert_can_access_site, S3).
    ("api/v1/endpoints/unifi_deps.py", "_get_controller"): "the level is asserted after it",
    # Evidence: get and download read; the delete checks device:delete at the site.
    ("modules/cameras/api.py", "_get_evidence_or_404"): "its delete checks the level",
    ("modules/collector/api.py", "top_talkers"): "a GET route",
    ("modules/gateway/api/drift_api.py", "list_suppression_rules"): "a GET route",
}


def _calling_functions(node: ast.AST, function: str, found: set[str]) -> None:
    """The functions (innermost) under ``node`` that call ``.can_access_site(``."""
    for child in ast.iter_child_nodes(node):
        name = function
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = child.name
        if (
            isinstance(child, ast.Call)
            and isinstance(child.func, ast.Attribute)
            and child.func.attr == "can_access_site"
        ):
            found.add(function)
        _calling_functions(child, name, found)


def _direct_calls() -> set[tuple[str, str]]:
    calls: set[tuple[str, str]] = set()
    for path in sorted(APP.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if ".can_access_site(" not in text:
            continue
        functions: set[str] = set()
        _calling_functions(ast.parse(text), "<module>", functions)
        calls |= {(path.relative_to(APP).as_posix(), name) for name in functions}
    return calls


def test_a_site_grant_is_checked_through_site_access() -> None:
    new = sorted(_direct_calls() - set(REVIEWED))
    assert not new, (
        "can_access_site() called directly (a read grant passes it; use "
        f"assert_can_access_site or can_reach_site, S3): {new}"
    )


def test_the_reviewed_list_names_only_calls_that_are_there() -> None:
    gone = sorted(set(REVIEWED) - _direct_calls())
    assert not gone, f"listed but no longer there (drop them): {gone}"
