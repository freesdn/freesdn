# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Ratchet: a connection opened to a device is closed again, with ``disconnect``.

The brain VPN flows asked their adapter for ``close``, which no adapter has, behind a
``hasattr`` that hid it: every run left its connection open (E717). Three rules for
``backend/app``:

* nothing called an adapter is asked for ``close`` or ``aclose``;
* a function outside ``app/adapters`` that calls ``connect()`` on an adapter does it in a
  ``try`` whose ``finally`` disconnects, or is in ``HANDS_OVER``;
* a function that is given a connected adapter by one of ``CONNECTS`` disconnects it in a
  ``finally``, enters it (``async with``) or returns it to its own caller.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2]

#: The pool's own way out for an adapter without ``disconnect``, which none is.
ASKS_FOR_CLOSE: dict[str, int] = {"app/adapters/pool.py": 2}

#: Functions that connect an adapter, or are given one, for somebody else to close, and
#: who does.
HANDS_OVER: dict[str, str] = {
    "app/api/v1/endpoints/unifi_deps.py:shared_unifi_adapter": "the pool",
    "app/modules/cameras/api.py:_get_adapter_for_camera": "its caller",
    "app/modules/cameras/api.py:export_video_clip": "the clip's response",
    "app/modules/cameras/api.py:get_or_create_hikvision_adapter": "the camera cache",
    "app/modules/cameras/service.py:_connect_autodetect": "its caller",
    "app/modules/cameras/service.py:_get_camera_and_adapter": "its caller",
    "app/modules/hypervisor/service.py:_get_adapter": "its caller",
    "app/services/adapter_base.py:_get_adapter": "the pool",
    "app/services/adapter_base.py:_get_client": "the pool",
    "app/services/adapter_freepbx_base.py:_get_client": "its caller, _pbx_client",
    "app/services/adapter_proxmox_vm.py:build_proxmox_adapter": "its caller",
    "app/services/adapter_truenas_storage.py:build_truenas_adapter": "its caller",
    "app/tasks/sync.py:_probe_omada_keeping_session": "itself; the login is kept",
}

#: Functions whose caller has to close what they return. Only names that mean this alone:
#: a ``_get_adapter`` is a pooled session in one service and a new one in another.
CONNECTS = {
    "_connect_autodetect",
    "_connect_ptz_target",
    "_get_adapter_for_camera",
    "_get_camera_and_adapter",
    "_get_proxmox_adapter",
    "_get_truenas_adapter",
    "build_proxmox_adapter",
    "build_truenas_adapter",
}

#: What closes an adapter: ``disconnect``, or a helper that calls it.
_CLOSERS = {"disconnect", "_close_quietly", "close_proxmox_adapter", "__aexit__"}

_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _called(node: ast.AST) -> str:
    """The bare name of what a call calls, "" for anything else."""
    if not isinstance(node, ast.Call):
        return ""
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return node.func.id if isinstance(node.func, ast.Name) else ""


def _is_adapter(node: ast.AST) -> bool:
    return "adapter" in ast.unparse(node).rsplit(".", 1)[-1].lower()


def _closes(block: list[ast.stmt]) -> bool:
    """Whether the block names a closer: the automation's camera actions hand
    ``adapter.disconnect`` on, to run it apart, and do not call it themselves."""
    return any(
        (isinstance(node, ast.Attribute) and node.attr in _CLOSERS)
        or (isinstance(node, ast.Name) and node.id in _CLOSERS)
        for stmt in block
        for node in ast.walk(stmt)
    )


def _own_nodes(function: _Function) -> Iterator[ast.AST]:
    """The nodes of a function without those of the functions defined in it."""
    todo: list[ast.AST] = list(ast.iter_child_nodes(function))
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, _Function):
            todo.extend(ast.iter_child_nodes(node))


def _asks_for_close(tree: ast.AST) -> list[int]:
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in ("close", "aclose"):
            asked: ast.AST = node.value
        elif (
            isinstance(node, ast.Call)
            and _called(node) in ("hasattr", "getattr")
            and len(node.args) > 1
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value in ("close", "aclose")
        ):
            asked = node.args[0]
        else:
            continue
        if _is_adapter(asked):
            lines.append(node.lineno)
    return lines


def _left_open(tree: ast.AST, path: str) -> list[str]:
    """``path:function`` of each function that leaves an adapter's connection open."""
    found = []
    for function in (node for node in ast.walk(tree) if isinstance(node, _Function)):
        nodes = list(_own_nodes(function))
        tries = [node for node in nodes if isinstance(node, ast.Try) and _closes(node.finalbody)]
        guarded = {id(node) for block in tries for stmt in block.body for node in ast.walk(stmt)}
        by_hand = [
            node
            for node in nodes
            if _called(node) == "connect"
            and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and _is_adapter(node.func.value)
            and id(node) not in guarded
        ]
        handed_on = {
            id(inner)
            for node in nodes
            if isinstance(node, (ast.Return, ast.withitem))
            for inner in ast.walk(node)
        }
        given = [node for node in nodes if _called(node) in CONNECTS and id(node) not in handed_on]
        where = f"{path}:{function.name}"
        if (by_hand or (given and not tries)) and where not in HANDS_OVER:
            found.append(where)
    return found


def _trees() -> Iterator[tuple[str, ast.AST]]:
    for file in sorted((_BACKEND / "app").rglob("*.py")):
        path = file.relative_to(_BACKEND).as_posix()
        yield path, ast.parse(file.read_text(encoding="utf-8"))


def test_no_adapter_is_asked_for_a_close_it_does_not_have() -> None:
    found = {path: lines for path, tree in _trees() if (lines := _asks_for_close(tree))}
    counts = {path: len(lines) for path, lines in found.items()}
    assert counts == ASKS_FOR_CLOSE, (
        f"an adapter is closed with ``disconnect``, it has no ``close``: {found}"
    )


def test_every_connected_adapter_is_disconnected_again() -> None:
    left = [
        where
        for path, tree in _trees()
        if not path.startswith("app/adapters/")
        for where in _left_open(tree, path)
    ]
    assert left == [], (
        "these open a connection to a device and do not close it on every way out: use "
        f"``async with adapter`` or disconnect in a ``finally``: {left}"
    )


def test_every_function_that_hands_over_is_still_there() -> None:
    functions = {
        f"{path}:{node.name}"
        for path, tree in _trees()
        for node in ast.walk(tree)
        if isinstance(node, _Function)
    }
    assert set(HANDS_OVER) - functions == set()


_SAMPLES = {
    "closed": "adapter = make()\n    try:\n        await adapter.connect()\n"
    "    finally:\n        await adapter.disconnect()",
    "never_closed": "adapter = make()\n    await adapter.connect()\n    await adapter.disconnect()",
    "connected_before_the_try": "await adapter.connect()\n    try:\n        await work()\n"
    "    finally:\n        await adapter.disconnect()",
    "entered": "async with await build_proxmox_adapter(ctrl) as adapter:\n        pass",
    "returned": "return await build_proxmox_adapter(ctrl)",
    "given_and_closed": "adapter = await build_proxmox_adapter(ctrl)\n    try:\n        pass\n"
    "    finally:\n        await close_proxmox_adapter(adapter)",
    "given_and_kept": "adapter = await build_proxmox_adapter(ctrl)\n    return adapter.node",
    "asked_for_close": "adapter = await build_proxmox_adapter(ctrl)\n    try:\n        pass\n"
    "    finally:\n        if hasattr(adapter, 'close'):\n            await adapter.close()",
    "closed_apart": "adapter, _ = await _get_adapter_for_camera(cam, db)\n    try:\n"
    "        pass\n    finally:\n        _end_apart(adapter.disconnect)",
    "not_an_adapter": "await engine.connect()\n    await client.close()",
}


def test_the_scan_tells_a_closed_connection_from_an_open_one() -> None:
    """The rules themselves, on small samples."""
    trees = {
        name: ast.parse(f"async def {name}():\n    {body}\n") for name, body in _SAMPLES.items()
    }
    left = {name for name, tree in trees.items() if _left_open(tree, "app/x.py")}
    assert left == {"never_closed", "connected_before_the_try", "given_and_kept", "asked_for_close"}
    assert {name for name, tree in trees.items() if _asks_for_close(tree)} == {"asked_for_close"}
