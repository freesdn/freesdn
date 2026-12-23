# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The marker FreeSDN writes in the description of what a distribution makes on a
gateway, and the way back from it to the name. A reader that took the marker for the
operator's own label renamed FreeSDN's VLANs to it."""

from __future__ import annotations

import re
from typing import Any

_MARKER = "[FreeSdn:managed]"
# More than one: an import took the marker for the name, and the next distribution put
# another before it.
_MARKERS = re.compile(rf"{re.escape(_MARKER)}(?:\s*{re.escape(_MARKER)})*")
# pfSense's create adds a mark of its own to the end (``pfsense.adapter._made_mark``).
_CREATE_MARK = re.compile(r"\s+#[0-9a-f]{6}$")


def managed_marker(name: str) -> str:
    """The description of what a distribution makes for ``name``."""
    return f"{_MARKER} {name}"


def managed_name(description: Any) -> str | None:
    """The name in a ``managed_marker`` as a device gives it back ("" where it holds
    none), or None for a text that is not one: the operator's own."""
    rest = _after_markers(description)
    return None if rest is None else _CREATE_MARK.sub("", rest).strip()


def whole_name(stored: str, label: str) -> str | None:
    """``managed_name`` of a name an earlier import took from a device's label, cut to the
    64 characters a name has: whole again where the device's ``label`` now begins with it.
    None for a stored name that is no label."""
    cut, now = _after_markers(stored), _after_markers(label)
    if cut is not None and now is not None and now.strip().startswith(cut.strip()):
        return managed_name(label)
    return managed_name(stored)


def _after_markers(text: Any) -> str | None:
    text = str(text or "").strip()
    found = _MARKERS.match(text)
    return text[found.end() :] if found else None
