# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No route stores the filter for reading as the owner of a row, a record or an event (E1759).

``org_scope_or_platform`` answers None for the account of the setup, a super administrator
with an organization: a filter that says "every organization". Stored as an owner, that
None is a server error where the column takes no null, and elsewhere a row, an audit entry
or an event nobody in the organization sees.

This reads the server's code and follows the value: out of the functions that return it,
through names and arguments, into what stores an organization. A camera's settings were
recorded without one because the filter went through two functions on its way, which a
look at the calls alone did not show.

Functions are told apart by name only, so one that shares its name with one that stores
counts as storing. Give such a call the caller's own organization, or the one of the row
it is about; both are right for a filter as well once the row was found.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

import app as package

FILTER = "org_scope_or_platform"
_OWNER = {"organization_id", "org_id"}
#: Asked with an organization, stores none.
_QUESTIONS = {"AuditQuery"}
_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _called(call: ast.Call) -> str:
    return getattr(call.func, "id", getattr(call.func, "attr", ""))


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _is_filter(node: ast.AST, names: set[str], filters: set[str]) -> bool:
    """Whether an expression can be the filter: a call of it, or a name that holds it."""
    if isinstance(node, ast.Call):
        if _called(node) in {"str", "UUID", "cast"}:
            return any(_is_filter(given, names, filters) for given in node.args)
        return _called(node) in filters
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.IfExp):
        sides = (node.body, node.orelse)
        # Written out: ``None if is_unscoped_superuser(user) else user.organization_id``
        by_hand = "superuser" in ast.unparse(node.test) and any(map(_is_none, sides))
        return by_hand or any(_is_filter(side, names, filters) for side in sides)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        # "The filter, or else the account's own organization" is an owner.
        return all(_is_filter(side, names, filters) for side in node.values)
    return False


class _Code:
    """The functions of some files, and which of their parameters are stored as an owner."""

    def __init__(self, sources: dict[str, str]) -> None:
        #: file, name (its class's for a constructor), function, the nodes of it that matter
        self.functions: list[tuple[str, str, _Function, list[ast.AST]]] = []
        self.parameters: dict[str, list[list[str]]] = {}
        for path, source in sources.items():
            for owner in ast.walk(ast.parse(source)):
                for function in ast.iter_child_nodes(owner):
                    if isinstance(function, _FUNCTION):
                        self._add(path, function, owner, FILTER in source or "superuser" in source)
        #: (function, parameter): the audit log's own is where it starts.
        self.stores = {("log", "organization_id")}
        waiting = [
            (name, given.arg, _still_given(function, given.arg), nodes)
            for _, name, function, nodes in self.functions
            for given in ast.walk(function.args)
            if isinstance(given, ast.arg) and given.arg in _OWNER
        ]
        grown = True
        while grown:
            new = {(n, p) for n, p, seen, nodes in waiting if any(self._stored(nodes, seen, set()))}
            grown = not new <= self.stores
            self.stores |= new
            waiting = [each for each in waiting if each[:2] not in self.stores]

    def _add(self, path: str, function: _Function, owner: ast.AST, may_ask: bool) -> None:
        positional = [a.arg for a in [*function.args.posonlyargs, *function.args.args]]
        given = {*positional, *(a.arg for a in function.args.kwonlyargs)}
        name = function.name
        if isinstance(owner, ast.ClassDef):
            if positional[:1] in (["self"], ["cls"]):
                positional = positional[1:]
            name = owner.name if name == "__init__" else name
        self.parameters.setdefault(name, []).append(positional)
        if may_ask or given & _OWNER:
            kinds = (ast.Assign, ast.Call, ast.Dict, ast.Return)
            nodes = [node for node in ast.walk(function) if isinstance(node, kinds)]
            self.functions.append((path, name, function, nodes))

    def _stored(self, nodes: list[ast.AST], names: set[str], filters: set[str]) -> Iterator[str]:
        """What in a function stores the filter, or the names that hold it."""
        for _ in range(3):  # a name given on to a name
            names = names | {
                target.id
                for node in nodes
                if isinstance(node, ast.Assign) and _is_filter(node.value, names, filters)
                for target in node.targets
                if isinstance(target, ast.Name)
            }
        for node in nodes:
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if getattr(key, "value", None) in _OWNER and _is_filter(value, names, filters):
                        yield "a dictionary"
            elif isinstance(node, ast.Assign) and _is_filter(node.value, names, filters):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr in _OWNER:
                        yield ast.unparse(target)
                    elif isinstance(target, ast.Subscript):
                        if getattr(target.slice, "value", None) in _OWNER:
                            yield ast.unparse(target)
            elif isinstance(node, ast.Call) and _called(node) not in _QUESTIONS:
                name = _called(node)
                a_row = name[:1].isupper() and name not in self.parameters
                given = {k.arg for k in node.keywords if _is_filter(k.value, names, filters)}
                for positional in self.parameters.get(name, []):
                    given |= {
                        parameter
                        for parameter, value in zip(positional, node.args, strict=False)
                        if _is_filter(value, names, filters)
                    }
                if any((name, p) in self.stores or (a_row and p in _OWNER) for p in given):
                    yield name

    def stored_filters(self) -> list[str]:
        filters: dict[str, set[str]] = {path: {FILTER} for path, *_ in self.functions}
        for _ in range(2):  # a function of the file that returns it, and one of that one
            for path, name, _function, nodes in self.functions:
                if any(
                    isinstance(node, ast.Return)
                    and node.value is not None
                    and _is_filter(node.value, set(), filters[path])
                    for node in nodes
                ):
                    filters[path].add(name)
        return sorted(
            {
                f"{path}: {function.name} -> {store}"
                for path, _name, function, nodes in self.functions
                for store in self._stored(nodes, set(), filters[path])
            }
        )


def _still_given(function: _Function, parameter: str) -> set[str]:
    """The parameter, unless the function first replaces what it was given."""
    for statement in function.body:
        if isinstance(statement, ast.Assign) and not _is_filter(
            statement.value, {parameter}, set()
        ):
            if any(getattr(target, "id", None) == parameter for target in statement.targets):
                return set()
    return {parameter}


SEEN = """
def _scope(user):
    return org_scope_or_platform(user)

def _own(user):
    return org_scope_or_platform(user) or user.organization_id

def _record(db, organization_id):
    audit.log(organization_id=organization_id)

def _write(db, *, organization_id):
    _record(db, organization_id)

def _write_for(db, camera, organization_id):
    organization_id = camera.organization_id or organization_id
    _record(db, organization_id)

class Service:
    def __init__(self, db, organization_id):
        self.organization_id = organization_id

    def find(self, organization_id):
        return select(Row).where(Row.organization_id == organization_id)

def a_row(user):
    org = org_scope_or_platform(user)
    Row(organization_id=org)

def through_a_helper(user):
    Row(organization_id=_scope(user))

def written_out(user):
    Row(organization_id=None if is_unscoped_superuser(user) else user.organization_id)

def through_two_functions(user):
    _write(db, organization_id=org_scope_or_platform(user))

def in_a_service(user):
    Service(db, _scope(user))

def in_a_dictionary(user):
    data = {"organization_id": org_scope_or_platform(user)}
    data["organization_id"] = _scope(user)

def right(user, service):
    Row(organization_id=_own(user))
    _write_for(db, camera, org_scope_or_platform(user))
    service.find(org_scope_or_platform(user))
    AuditQuery(organization_id=_scope(user))
"""


def test_the_way_of_the_filter_is_followed() -> None:
    assert _Code({"x": SEEN}).stored_filters() == [
        "x: a_row -> Row",
        "x: in_a_dictionary -> a dictionary",
        "x: in_a_dictionary -> data['organization_id']",
        "x: in_a_service -> Service",
        "x: through_a_helper -> Row",
        "x: through_two_functions -> _write",
        "x: written_out -> Row",
    ]


def test_no_filter_for_reading_is_stored_as_an_owner() -> None:
    root = Path(package.__file__).parent
    sources = {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in root.rglob("*.py")
    }
    assert FILTER in sources["core/dependencies.py"]
    assert _Code(sources).stored_filters() == []
