# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No reply carries an exception's text except through ``reply_text`` (SORT N6).

An exception's name is the one bound by ``except ... as name``, or the exception
parameter of a function registered with ``@app.exception_handler(...)``. A reply
that uses it (or a name assigned from it in the same block) in an ``HTTPException``
detail, a ``JSONResponse`` content, or, in a module that builds an ``APIRouter``, a
returned value, shows the exception's text. That text can quote a URL with a login,
so it goes through ``app.core.url_secrets.reply_text``, which hides it whole when it
may hold a credential. Status codes and headers taken from an exception are not text.

The same holds for an adapter result's error anywhere in ``app/``: an
``HTTPException`` detail or a ``JSONResponse`` content that shows ``<x>.error`` (as
it is, or in an f-string) goes through ``reply_text``; a fallback after ``or`` may
stay outside it. Adapters fill ``error`` from ``str(exc)``.

Outside ``app/adapters`` (whose results are wrapped where a reply shows them), an
error field holds such text only through ``reply_text`` too: a dict key or a keyword
named like an error (``"error": result.error``, ``error=result.error``), and a
record's error attribute or keyword set from an exception's text
(``task.error_message = str(exc)``), which a reply reads later. Logging calls are
not replies. RECORD_KEPT lists the places that keep it on purpose, with the reason.
A message-like field (``message``, ``detail``, ``reason``, ``msg``) set from an
exception's text or an adapter result's error counts the same (N6d): service results
pass their ``message`` to a reply as it is. In ``app/adapters`` only the message-like
fields count: an adapter's error fields are its results' errors, wrapped where a reply
shows them, while a result's message is shown as it is.

ALLOWED lists files not yet swept, with their count; the count only goes down.
KEPT lists the functions that show an exception's text on purpose, with the reason.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"
# reply_text, and the mappers that answer an exception with fixed or reviewed text
# only: _sanitize_adapter_error (a fixed text per exception class) and
# backup_failure_detail (only the backup's own diagnostic types keep their text).
SAFE = {"reply_text", "_sanitize_adapter_error", "backup_failure_detail"}
SINKS = {"HTTPException", "JSONResponse"}
# An exception's attributes that are not its text: codes, headers, ids.
# An exception's class name (``type(exc).__name__``) is not its text either.
NOT_TEXT = {"status_code", "code", "headers", "error_type", "module_id", "__name__"}

# Files not swept yet, with their count. Every file is swept: a new entry needs a
# reason, and the count only goes down.
ALLOWED: dict[str, int] = {}

KEPT: dict[tuple[str, str], str] = {
    ("core/middleware.py", "adapter_confirmation_required_handler"): (
        "the adapters' own fixed text, which the confirm dialog shows; no raise of "
        "AdapterConfirmationRequiredError passes a device's or a library's text"
    ),
    ("core/middleware.py", "http_exception_handler"): (
        "passes on the detail an HTTPException was raised with; the raise sites are what "
        "this ratchet checks"
    ),
}


def _name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _not_text(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr in NOT_TEXT
    if isinstance(node, ast.Call) and _name(node.func) == "getattr":
        attr = node.args[1] if len(node.args) > 1 else None
        return isinstance(attr, ast.Constant) and attr.value in NOT_TEXT
    return False


def _uses(node: ast.AST, tainted: set[str]) -> bool:
    if isinstance(node, ast.Call) and _name(node.func) in SAFE:
        return False
    if _not_text(node):
        return False
    if isinstance(node, ast.Name) and node.id in tainted:
        return True
    if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    return any(_uses(child, tainted) for child in ast.iter_child_nodes(node))


def _block_nodes(body: list[ast.stmt]) -> Iterator[ast.AST]:
    stack: list[ast.AST] = list(reversed(body))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _content(call: ast.Call) -> list[ast.AST]:
    args: list[ast.AST] = list(
        call.args[1:] if _name(call.func) == "HTTPException" else call.args[:1]
    )
    return args + [k.value for k in call.keywords if k.arg in ("detail", "content")]


def _text_uses(node: ast.AST, tainted: set[str]) -> int:
    """Places in a reply value that show the exception's text unwrapped."""
    if isinstance(node, ast.Call) and _name(node.func) in SAFE and node.args:
        inner = node.args[0]
        if isinstance(inner, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return _text_uses(inner, tainted)
    if not _uses(node, tainted):
        return 0
    if isinstance(node, ast.Dict):
        parts = [k for k in node.keys if k is not None] + list(node.values)
        return sum(_text_uses(p, tainted) for p in parts)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return sum(_text_uses(e, tainted) for e in node.elts)
    if isinstance(node, ast.Starred):
        return _text_uses(node.value, tainted)
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        # reply_text passes objects through: a list of models is checked inside.
        return _text_uses(node.elt, tainted)
    if isinstance(node, ast.Call):
        name = _name(node.func)
        if name in SINKS:
            return sum(_text_uses(a, tainted) for a in _content(node))
        if name[:1].isupper() or name == "dict":
            parts = list(node.args) + [k.value for k in node.keywords]
            return sum(_text_uses(p, tainted) for p in parts)
    return 1


def _exception_blocks(tree: ast.Module) -> Iterator[tuple[str, str, list[ast.stmt]]]:
    """(enclosing function, exception name, block) for each place an exception is bound."""
    functions = [
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    # ast.walk is breadth-first: an inner function comes later and wins, so each node
    # ends up owned by its nearest enclosing function.
    owner: dict[int, str] = {}
    for function in functions:
        for node in ast.walk(function):
            if node is not function:
                owner[id(node)] = function.name
    for function in functions:
        registered = any(
            isinstance(d, ast.Call) and _name(d.func) == "exception_handler"
            for d in function.decorator_list
        )
        if registered and len(function.args.args) >= 2:
            yield function.name, function.args.args[1].arg, function.body
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.name:
            yield owner.get(id(node), "<module>"), node.name, node.body


def _unwrapped() -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        source = path.read_text(encoding="utf-8")
        routed = "APIRouter(" in source
        for function, name, body in _exception_blocks(ast.parse(source)):
            tainted = {name}
            nodes = list(_block_nodes(body))
            for node in nodes:
                if isinstance(node, ast.Assign) and _uses(node.value, tainted):
                    tainted.update(t.id for t in node.targets if isinstance(t, ast.Name))
                elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                    if isinstance(node.target, ast.Name) and _uses(node.value, tainted):
                        tainted.add(node.target.id)
            for node in nodes:
                if isinstance(node, ast.Call) and _name(node.func) in SINKS:
                    found[(rel, function)] += sum(_text_uses(a, tainted) for a in _content(node))
                elif routed and isinstance(node, ast.Return) and node.value is not None:
                    if not (isinstance(node.value, ast.Call) and _name(node.value.func) in SINKS):
                        found[(rel, function)] += _text_uses(node.value, tainted)
    return +found


def _per_file() -> Counter[str]:
    per: Counter[str] = Counter()
    for (rel, function), count in _unwrapped().items():
        if (rel, function) not in KEPT:
            per[rel] += count
    return per


def test_no_new_reply_shows_an_exceptions_text_unwrapped() -> None:
    over = {rel: count for rel, count in _per_file().items() if count > ALLOWED.get(rel, 0)}
    assert not over, (
        f"Replies that show an exception's text as it came: {over}. Pass the text through "
        "app.core.url_secrets.reply_text (a device's or a library's error can quote a URL "
        "with a login)."
    )


def test_the_allowed_counts_only_go_down() -> None:
    found = _per_file()
    lower = {rel: found.get(rel, 0) for rel, count in ALLOWED.items() if found.get(rel, 0) < count}
    assert not lower, f"Swept since: lower or remove these ALLOWED entries: {lower}"


def test_every_kept_function_still_shows_an_exceptions_text() -> None:
    found = _unwrapped()
    stale = [key for key in KEPT if not found.get(key)]
    assert not stale, f"KEPT entries that no longer show an exception's text: {stale}"


def _shows_result_error(node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and _name(node.func) in SAFE:
        return False
    if isinstance(node, ast.Attribute) and node.attr == "error":
        return True
    if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    return any(_shows_result_error(child) for child in ast.iter_child_nodes(node))


def _result_error_places(node: ast.AST) -> int:
    """Places in a reply value that show an ``<x>.error`` unwrapped."""
    if not _shows_result_error(node):
        return 0
    if isinstance(node, ast.BoolOp):
        return sum(_result_error_places(v) for v in node.values)
    if isinstance(node, ast.IfExp):
        return _result_error_places(node.body) + _result_error_places(node.orelse)
    if isinstance(node, ast.Dict):
        parts = [k for k in node.keys if k is not None] + list(node.values)
        return sum(_result_error_places(p) for p in parts)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return sum(_result_error_places(e) for e in node.elts)
    if isinstance(node, ast.Call):
        name = _name(node.func)
        if name in SINKS:
            return sum(_result_error_places(a) for a in _content(node))
        if name[:1].isupper() or name == "dict":
            parts = list(node.args) + [k.value for k in node.keywords]
            return sum(_result_error_places(p) for p in parts)
    return 1


def _unwrapped_result_errors() -> Counter[str]:
    found: Counter[str] = Counter()
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and _name(node.func) in SINKS:
                found[rel] += sum(_result_error_places(a) for a in _content(node))
    return +found


def test_no_reply_shows_an_adapter_results_error_unwrapped() -> None:
    found = _unwrapped_result_errors()
    assert not found, (
        f"Replies that show an adapter result's error as it came: {dict(found)}. Pass it "
        "through app.core.url_secrets.reply_text (keep a fallback outside: "
        'reply_text(result.error) or "... failed").'
    )


def test_the_result_error_check_sees_each_form() -> None:
    shapes = {
        'HTTPException(502, detail=result.error or "failed")': 1,
        'HTTPException(502, result.error or "failed")': 1,
        'HTTPException(502, detail=f"Read failed: {result.error}")': 1,
        "JSONResponse({'detail': result.error}, status_code=502)": 1,
        'HTTPException(502, detail=reply_text(result.error) or "failed")': 0,
        'HTTPException(502, detail=reply_text(f"Read failed: {result.error}"))': 0,
        "HTTPException(502, detail=result.error_code)": 0,
    }
    for source, expected in shapes.items():
        call = ast.parse(source, mode="eval").body
        assert isinstance(call, ast.Call)
        count = sum(_result_error_places(a) for a in _content(call))
        assert count == expected, source


# --- Error fields: the dict, model and record forms (N6c) -------------------------

#: Dict keys, keywords and attributes that carry an error's text to a reply or a record.
ERROR_FIELDS = {"error", "error_message", "last_error", "execution_error", "push_error"}
#: Message-like keys and keywords: a reply shows them as they are (N6d).
MESSAGE_FIELDS = {"message", "detail", "reason", "msg"}
TEXT_FIELDS = ERROR_FIELDS | MESSAGE_FIELDS
#: Names a logging call starts from: its keywords go to the log, not a reply.
LOG_ROOTS = {"log", "logger", "_log", "_logger", "LOG", "LOGGER", "structlog"}

RECORD_KEPT: dict[tuple[str, str], str] = {
    ("adapters/openwrt/client.py", "reload_network"): (
        "the client's refused-reload answer, read only by its adapter's _reload, which"
        " shows the reason through reply_text (the log keeps it whole)"
    ),
    ("adapters/openwrt/client.py", "restart_service"): (
        "the same answer for an init script; _reload shows it through reply_text, and"
        " restart_service puts it in its result's error, wrapped where a reply shows it"
    ),
    ("adapters/sent_secrets.py", "without_sent_secrets"): (
        "takes the secrets the request sent out of an adapter error's message; the"
        " error stays an adapter error, which every reply shows through reply_text"
    ),
    ("core/fabric/execution.py", "to_dict"): (
        "the operation result's own form, like AdapterResult.to_dict; a reply or a stored "
        "run built from it wraps its error (negotiator._run_step, fabric._run_dict)"
    ),
}


def _is_log_call(call: ast.Call) -> bool:
    func: ast.AST = call.func
    while isinstance(func, ast.Attribute):
        if func.attr in LOG_ROOTS:
            return True
        func = func.value
    return isinstance(func, ast.Name) and func.id in LOG_ROOTS


def _logged(tree: ast.AST) -> set[int]:
    inside: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _is_log_call(node):
            inside.update(id(sub) for sub in ast.walk(node))
    return inside


def _error_fields(node: ast.AST, fields: set[str] = TEXT_FIELDS) -> list[ast.AST]:
    """The values ``node`` puts into an error or a message field."""
    if isinstance(node, ast.Dict):
        return [
            value
            for key, value in zip(node.keys, node.values, strict=True)
            if isinstance(key, ast.Constant) and key.value in fields
        ]
    if isinstance(node, ast.Call):
        return [k.value for k in node.keywords if k.arg in fields]
    if isinstance(node, ast.Assign):
        return [
            node.value
            for target in node.targets
            if isinstance(target, ast.Attribute) and target.attr in fields
        ]
    return []


def _owners(tree: ast.Module) -> dict[int, str]:
    owner: dict[int, str] = {}
    for function in ast.walk(tree):
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for node in ast.walk(function):
                if node is not function:
                    owner[id(node)] = function.name
    return owner


def _unwrapped_error_fields(tree: ast.Module, fields: set[str] = TEXT_FIELDS) -> Counter[str]:
    """Per function: error fields that show an ``<x>.error`` or an exception's text."""
    found: Counter[str] = Counter()
    logged = _logged(tree)
    owner = _owners(tree)
    for node in ast.walk(tree):
        if id(node) not in logged:
            for value in _error_fields(node, fields):
                if _shows_result_error(value):
                    found[owner.get(id(node), "<module>")] += 1
    for function, name, body in _exception_blocks(tree):
        tainted = {name}
        nodes = list(_block_nodes(body))
        for node in nodes:
            if isinstance(node, ast.Assign) and _uses(node.value, tainted):
                tainted.update(t.id for t in node.targets if isinstance(t, ast.Name))
        for node in nodes:
            if id(node) not in logged:
                for value in _error_fields(node, fields):
                    if _uses(value, tainted) and not _shows_result_error(value):
                        found[function] += 1
    return +found


def _unwrapped_error_fields_in_app() -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        fields = MESSAGE_FIELDS if rel.startswith("adapters/") else TEXT_FIELDS
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function, count in _unwrapped_error_fields(tree, fields).items():
            found[(rel, function)] += count
    return found


def test_no_error_field_holds_an_error_text_unwrapped() -> None:
    found = {
        key: count
        for key, count in _unwrapped_error_fields_in_app().items()
        if key not in RECORD_KEPT and key not in KEPT
    }
    assert not found, (
        f"Error fields that hold an adapter result's error or an exception's text as it "
        f"came: {found}. Pass the value through app.core.url_secrets.reply_text where it "
        "is built (a reply shows it, or a record a reply reads stores it)."
    )


def test_every_kept_error_field_is_still_there() -> None:
    found = _unwrapped_error_fields_in_app()
    stale = [key for key in RECORD_KEPT if not found.get(key)]
    assert not stale, f"RECORD_KEPT entries that no longer hold an error's text: {stale}"


def test_the_error_field_check_sees_each_form() -> None:
    shapes = {
        'def f(result):\n    return {"error": result.error}': 1,
        "def f(result):\n    return Reply(error=result.error or result.message)": 1,
        "def f(row, result):\n    row.push_error = result.error": 1,
        "def f(task):\n    try:\n        go()\n    except Exception as exc:\n"
        "        task.error_message = str(exc)[:500]": 1,
        "def f(task):\n    try:\n        go()\n    except Exception as exc:\n"
        '        task.error_message = f"Dispatch failed: {exc}"': 1,
        "def f(job):\n    try:\n        go()\n    except Exception as e:\n"
        "        return Result(success=False, error=str(e))": 1,
        'def f(result):\n    return {"error": reply_text(result.error)}': 0,
        "def f(task):\n    try:\n        go()\n    except Exception as exc:\n"
        "        task.error_message = reply_text(str(exc))[:500]": 0,
        "def f(task):\n    try:\n        go()\n    except Exception as exc:\n"
        '        logger.warning("failed", error=str(exc))': 0,
        "def f(task):\n    try:\n        go()\n    except Exception as exc:\n"
        '        task.error_message = "Dispatch failed"': 0,
        'def f(result):\n    return {"error_code": result.error_code}': 0,
    }
    for source, expected in shapes.items():
        found = _unwrapped_error_fields(ast.parse(source))
        assert sum(found.values()) == expected, source


def test_the_message_field_check_sees_each_form() -> None:
    shapes = {
        "def f():\n    try:\n        go()\n    except Exception as e:\n"
        '        return {"success": False, "message": str(e)}': 1,
        "def f():\n    try:\n        go()\n    except ValueError as e:\n"
        '        return {"message": f"Rejected config: {e}"}': 1,
        "def f():\n    try:\n        go()\n    except Exception as e:\n"
        '        return {"message": str(e) or repr(e)}': 1,
        "def f(error):\n    try:\n        go()\n    except Exception as exc:\n"
        '        return {"reason": exc}': 1,
        "def f():\n    try:\n        go()\n    except Exception as exc:\n"
        '        return Item(details={"message": str(exc)[:200]})': 1,
        "def f(scan):\n    try:\n        go()\n    except Exception as exc:\n"
        '        scan.meta["progress"] = {"message": f"Scan failed: {exc}"}': 1,
        'def f(result):\n    return {"message": result.message or str(result.error)}': 1,
        "def f():\n    try:\n        go()\n    except Exception as e:\n"
        '        return {"message": reply_text(f"Rejected config: {e}")}': 0,
        "def f():\n    try:\n        go()\n    except Exception as e:\n"
        '        return {"message": "Rejected config: " + reply_text(e)}': 0,
        "def f():\n    try:\n        go()\n    except Exception as e:\n"
        '        return {"message": f"Sync failed ({type(e).__name__})"}': 0,
        "def f():\n    try:\n        go()\n    except Exception as e:\n"
        '        logger.warning("failed", reason=str(e))': 0,
        "def f():\n    try:\n        go()\n    except Exception as e:\n"
        '        return {"message": "Could not connect"}': 0,
    }
    for source, expected in shapes.items():
        found = _unwrapped_error_fields(ast.parse(source))
        assert sum(found.values()) == expected, source
