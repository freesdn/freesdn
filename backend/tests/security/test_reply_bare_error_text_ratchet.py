# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An API reply shows a stored or returned error text through ``reply_text`` (SORT E430).

A device's or a library's text can quote a URL with a login. The routes masked the
exceptions they caught, but sent ``result.message`` of an adapter, a job's
``error_message`` or a state's ``last_error`` as it was.

Counted in the API files: a value named like an error or a message (a dict's key, a
keyword, an ``HTTPException`` detail) that is a bare attribute of that kind. KEPT lists
what is no error of a device or a library, with the reason.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"
LOGGING = {"debug", "info", "warning", "error", "exception", "critical"}
TEXTS = {"error", "errors", "message", "error_message", "last_error", "failure_reason"}
FIELDS = TEXTS | {"detail", "reason", "msg", "controller_warning"}

#: file -> (how many, why they stay)
KEPT: dict[str, tuple[int, str]] = {
    "api/v1/endpoints/enterprise.py": (1, "a request's own text on its way into the database"),
    "modules/ai/api.py": (1, "the operator's own chat message on its way to the model"),
    "modules/collector/api.py": (2, "a device's syslog line is the content of the page"),
}


def _is_bare(node: ast.AST) -> bool:
    match node:
        case ast.Attribute():
            return node.attr in TEXTS
        case ast.BoolOp():
            return any(map(_is_bare, node.values))
        case ast.IfExp():
            return _is_bare(node.body) or _is_bare(node.orelse)
        case ast.JoinedStr():
            return any(isinstance(v, ast.FormattedValue) and _is_bare(v.value) for v in node.values)
        case ast.Call(func=ast.Name(id="getattr"), args=[_, ast.Constant(value=str(name)), *_]):
            return name in TEXTS
        case ast.Call(func=ast.Attribute(attr="get"), args=[ast.Constant(value=str(name)), *_]):
            return name in TEXTS
        case ast.Call(func=ast.Name(id="str" | "list")):
            return any(map(_is_bare, node.args))
    return False


def _count(tree: ast.Module) -> int:
    found = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            found += sum(
                isinstance(key, ast.Constant) and key.value in FIELDS and _is_bare(value)
                for key, value in zip(node.keys, node.values, strict=True)
            )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in LOGGING:
                continue
            found += sum(kw.arg in FIELDS and _is_bare(kw.value) for kw in node.keywords)
            if isinstance(node.func, ast.Name) and node.func.id == "HTTPException":
                found += sum(map(_is_bare, node.args[1:2]))
    return found


def test_no_reply_shows_an_error_text_as_it_came() -> None:
    counted: Counter[str] = Counter()
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        if "/api/" in f"/{rel}" or path.name.endswith("api.py"):
            counted[rel] = _count(ast.parse(path.read_text(encoding="utf-8")))
    expected = {rel: count for rel, (count, _why) in KEPT.items()}
    assert {rel: count for rel, count in counted.items() if count} == expected, (
        "an error text goes into a reply as it came: wrap it in reply_text(...)"
    )


def test_the_ratchet_sees_the_shapes_it_names() -> None:
    for source in (
        '{"message": result.message}',
        '{"error": getattr(result, "error", None) or "refused"}',
        "Out(last_error=state.last_error)",
        "HTTPException(502, result.error or 'refused')",
        "HTTPException(502, detail=f'refused: {result.message}')",
    ):
        assert _count(ast.parse(source)) == 1, source
    for source in (
        '{"message": reply_text(result.message)}',
        "logger.warning('refused', reason=result.error)",
        '{"count": result.error}',
    ):
        assert _count(ast.parse(source)) == 0, source
