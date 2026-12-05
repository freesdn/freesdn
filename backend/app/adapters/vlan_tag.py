# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An 802.1Q VLAN tag from what a caller passed.

The VLAN page sends a record's tag as text ("20"); adapters that find a VLAN
by its tag compared that text with integers, matched nothing and answered
"already absent" while the VLAN stayed.
"""

from __future__ import annotations

from typing import Any


def vlan_tag(value: Any) -> int | None:
    """``value`` as a tag (1 to 4094), from an int or its decimal text; else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        tag = value
    else:
        text = str(value).strip()
        if not (text.isascii() and text.isdigit()):
            return None
        tag = int(text)
    return tag if 1 <= tag <= 4094 else None
