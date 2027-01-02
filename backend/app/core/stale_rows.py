# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Is a device row still as the page read it? (project decision D5, stale edits)

An edit dialog may send back the row it opened. Just before the write the row is read
again; a key whose value differs (a key one of the two rows lacks counts) means the row
was changed on the device since, and the edit is refused with nothing written. Used by
the gateway page's rule and NAT edits (``app.modules.firewall.gateway_service``) and the
MikroTik tab's staged rule edits (``app.services.adapter_mikrotik_firewall``).
"""

from __future__ import annotations

from typing import Any

#: A key one of the two rows lacks: never the same as any value, ``None`` included.
_ABSENT = object()


def same_json_value(a: Any, b: Any) -> bool:
    """JSON equality, stricter than Python's: ``false`` is not ``0`` and a missing key is
    not ``null``; ``1`` and ``1.0`` are one number (a browser sends either back)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same_json_value(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same_json_value(x, y) for x, y in zip(a, b, strict=True))
    return type(a) is type(b) and a == b


def changed_keys(
    opened: dict[str, Any], now: dict[str, Any], ignored: frozenset[str] = frozenset()
) -> list[str]:
    """The top-level keys whose value differs between the row the dialog opened and the
    row the device holds now, ``ignored`` left out (keys that move on their own)."""
    keys = (set(opened) | set(now)) - ignored
    return sorted(
        key for key in keys if not same_json_value(opened.get(key, _ABSENT), now.get(key, _ABSENT))
    )
