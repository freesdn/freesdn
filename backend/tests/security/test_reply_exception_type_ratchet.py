# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A reply is given the exception, not ``str(exc)`` (SORT E88).

``reply_text`` names a certificate that was not accepted from the exception's type. A
text made from the exception first ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate
verify failed: ...") has lost it and is hidden whole. So:

* anywhere in ``app/``, what ``reply_text`` is given holds no ``str(exc)`` or
  ``f"{exc}"``: pass ``exc``, or ``exception_text(exc)`` as a part of a longer text;
* in ``app/adapters``, a result's text (a returned value, or a keyword named like an
  error or a message) takes ``exception_text(exc)``: a reply shows it later.

``exc`` is the name bound by ``except ... as name``. A comparison (``"x" in str(exc)``),
a ``raise`` (the new exception keeps the old one as its cause), a log line and
``{exc!r}`` are not such a text. KEPT lists what stays on purpose, with the reason.
"""

from __future__ import annotations

import ast
from collections import Counter
from functools import cache
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"
LOGGING = {"debug", "info", "warning", "error", "exception", "critical", "log"}
TEXT_FIELDS = {"error", "errors", "error_message", "message", "detail", "reason", "msg"}

#: (file, function) -> how many texts there keep ``str(exc)``, and why.
KEPT: dict[tuple[str, str], tuple[int, str]] = {}


def _name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else ""


def _is_text_of(node: ast.AST, names: dict[int, set[str]]) -> bool:
    """``str(exc)`` or the ``{exc}`` of an f-string, for a bound exception name."""
    if isinstance(node, ast.Call) and _name(node.func) == "str" and len(node.args) == 1:
        value = node.args[0]
    elif isinstance(node, ast.FormattedValue) and node.conversion in (-1, ord("s")):
        value = node.value
    else:
        return False
    return isinstance(value, ast.Name) and value.id in names.get(id(node), set())


def _lost(tree: ast.Module, *, adapter: bool) -> Counter[str]:
    parent = {id(child): node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    names: dict[int, set[str]] = {}
    for handler in ast.walk(tree):
        if isinstance(handler, ast.ExceptHandler) and handler.name:
            for node in ast.walk(handler):
                names.setdefault(id(node), set()).add(handler.name)
    found: Counter[str] = Counter()
    for node in ast.walk(tree):
        if not _is_text_of(node, names):
            continue
        counts, child, up = False, node, parent.get(id(node))
        while up is not None and not isinstance(up, ast.stmt):
            if isinstance(up, ast.Compare):
                break
            if isinstance(up, ast.Call) and child is not up.func:
                if _name(up.func) == "reply_text":
                    counts = True
                    break
                if isinstance(up.func, ast.Attribute) and up.func.attr in LOGGING:
                    break
            if adapter and isinstance(up, ast.keyword) and up.arg in TEXT_FIELDS:
                counts = True
            child, up = up, parent.get(id(up))
        else:
            if isinstance(up, ast.Raise):
                counts = False
            elif adapter and isinstance(up, ast.Return):
                counts = True
        if counts:
            while up is not None and not isinstance(up, (ast.FunctionDef, ast.AsyncFunctionDef)):
                up = parent.get(id(up))
            found[up.name if up is not None else "<module>"] += 1
    return found


@cache
def _all_lost() -> dict[tuple[str, str], int]:
    lost: dict[tuple[str, str], int] = {}
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function, count in _lost(tree, adapter=rel.startswith("adapters/")).items():
            lost[(rel, function)] = count
    return lost


def test_no_reply_text_lost_its_exceptions_type() -> None:
    over = {
        f"{rel}::{function}": count
        for (rel, function), count in _all_lost().items()
        if count > KEPT.get((rel, function), (0, ""))[0]
    }
    assert not over, (
        f"{sum(over.values())} texts made from an exception before a reply judges it: {over}. "
        "Pass the exception to reply_text, or exception_text(exc) into the longer text or the "
        "adapter's result."
    )


def test_kept_entries_are_exact_and_say_why() -> None:
    lost = _all_lost()
    stale = {key: kept for key, kept in KEPT.items() if lost.get(key, 0) != kept[0]}
    assert not stale, f"KEPT no longer matches the code: {stale}"
    assert all(len(reason) > 20 for _count, reason in KEPT.values())


def _count(source: str, *, adapter: bool = False) -> int:
    body = "def f():\n    try:\n        g()\n    except ValueError as exc:\n        " + source
    return sum(_lost(ast.parse(body), adapter=adapter).values())


def test_the_ratchet_sees_the_shapes_it_names() -> None:
    assert _count("return reply_text(str(exc))") == 1
    assert _count("x = reply_text(f'Failed: {exc}')") == 1
    assert _count("x = reply_text(str(exc) or 'failed')") == 1
    assert _count("raise HTTPException(502, detail=reply_text(str(exc)))") == 1
    assert _count("return Result(False, str(exc))", adapter=True) == 1
    assert _count("return Result(ok=False, error=f'Failed: {exc}')", adapter=True) == 1
    assert _count("results.append(Result(error=str(exc)))", adapter=True) == 1


def test_the_ratchet_leaves_the_rest_alone() -> None:
    assert _count("return reply_text(exc)") == 0
    assert _count("return reply_text(f'Failed: {exception_text(exc)}')") == 0
    assert _count("return Result(False, exception_text(exc))", adapter=True) == 0
    assert _count("return Result(False, str(exc))") == 0
    assert _count("raise Refused(f'Failed: {exc}') from exc", adapter=True) == 0
    assert _count("logger.warning('failed: %s', str(exc))", adapter=True) == 0
    assert _count("return 'timed out' in str(exc)", adapter=True) == 0
    assert _count("return reply_text(str(other))") == 0
