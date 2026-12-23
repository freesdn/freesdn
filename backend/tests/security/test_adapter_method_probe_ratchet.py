# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Ratchet: ``hasattr(adapter, "get_x")`` does not tell whether an adapter has ``get_x``.

``BaseAdapter.__getattr__`` answers every missing ``get_*``, ``create_*``, ``apply_*``...
with a stub that says NOT_SUPPORTED, and the base class has placeholders of its own. So
``hasattr(adapter, ...)`` and ``getattr(adapter, ..., None)`` find those methods on every
vendor's adapter. A bulk rule change on a MikroTik was reported as not applied, and the
stub's failed answer was sent on as a camera's recorded picture (E682). Ask
``app.services.device_writes.adapter_has`` instead.

What counts: ``hasattr(x, name)`` and ``getattr(x, name, default)`` in ``backend/app``,
where ``x`` is called an adapter and the base adapter answers for ``name``, or ``name`` is
only known at run time. Not counted: a method every adapter must have (``connect``), a name
the base adapter does not answer for (``set_active_site``), and a question to the class
(``type(adapter)``).

``BASELINE`` has the places that were there and do no harm: the stub's answer is handled
there, or the vendor is known to have the method. A count may only go down; lower its entry
then.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

from app.adapters.base import BaseAdapter

_BACKEND = Path(__file__).resolve().parents[2]

#: Path (relative to backend/) -> count.
BASELINE: dict[str, int] = {
    "app/api/v1/endpoints/controllers.py": 1,
    "app/modules/firewall/gateway_service.py": 2,
    "app/modules/gateway/services/distribution_service.py": 1,
    "app/modules/gateway/services/drift_service.py": 3,
    "app/modules/gateway/services/sync_service.py": 1,
    "app/services/adapter_omada_preflight.py": 1,
    "app/services/adapter_opnsense_preflight.py": 2,
    "app/services/adapter_proxmox_backup.py": 1,
    "app/services/adapter_proxmox_container.py": 1,
    "app/services/adapter_proxmox_node.py": 2,
    "app/services/adapter_proxmox_snapshot.py": 1,
    "app/services/adapter_proxmox_vm.py": 1,
    "app/services/adapter_unifi_common.py": 1,
    "app/services/controller_sync.py": 6,
    "app/services/device_control.py": 1,
    "app/services/device_writes.py": 1,  # adapter_has itself
    "app/tasks/discovery.py": 1,
    "app/tasks/firewall_monitor.py": 3,
    "app/tasks/omada_monitor.py": 1,
    "app/tasks/sync.py": 1,
}


class _Bare(BaseAdapter):
    """An adapter that implements nothing."""


_REQUIRED = frozenset(_Bare.__abstractmethods__)
_Bare.__abstractmethods__ = frozenset()  # so that one can be made
_BARE = _Bare.__new__(_Bare)


def _probes(source: str) -> list[str]:
    """The questions in ``source`` that the base adapter answers for every vendor."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        if (node.func.id, len(node.args)) not in {("hasattr", 2), ("getattr", 3)}:
            continue
        asked = ast.unparse(node.args[0])
        if "adapter" not in asked.lower() or asked.startswith(("type(", "BaseAdapter")):
            continue
        name = node.args[1]
        if isinstance(name, ast.Constant) and (
            name.value in _REQUIRED or not hasattr(_BARE, str(name.value))
        ):
            continue
        found.append(ast.unparse(node))
    return found


def test_the_scan_tells_a_wrong_question_from_a_right_one() -> None:
    wrong = [
        "hasattr(adapter, 'get_playback_frame')",
        "getattr(self._adapter, 'apply_firewall_changes', None)",
        "hasattr(adapter, 'update_dot1x_config')",  # a placeholder of the base class
        "getattr(build_adapter(gw), name, None)",
    ]
    right = [
        "adapter_has(adapter, 'get_playback_frame')",
        "hasattr(adapter, 'set_active_site')",
        "hasattr(adapter, 'connect')",
        "getattr(adapter, 'client', None)",
        "getattr(type(adapter), 'get_vlans', None)",
        "getattr(adapter, name)(site)",
        "getattr(device, 'firmware_version', None)",
    ]
    assert _probes("\n".join(wrong + right)) == wrong


def test_no_new_place_asks_an_adapter_this_way() -> None:
    now: Counter[str] = Counter()
    for path in (_BACKEND / "app").rglob("*.py"):
        if found := _probes(path.read_text(encoding="utf-8")):
            now[path.relative_to(_BACKEND).as_posix()] = len(found)
    changed = {
        path: f"{BASELINE.get(path, 0)} before, {now[path]} now"
        for path in sorted(BASELINE.keys() | now.keys())
        if BASELINE.get(path, 0) != now[path]
    }
    assert not changed, (
        "More than before: ask app.services.device_writes.adapter_has(adapter, name). "
        f"Fewer: lower the entry in BASELINE. {changed}"
    )
