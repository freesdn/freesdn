# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""What a controller sync keeps in a device's metadata, for the pages that show it."""

from __future__ import annotations

from typing import Any


def firmware_update_known(metadata: dict[str, Any] | None) -> bool:
    """True when the controller has said that newer firmware is there for the device.

    Omada marks it ``needUpgrade`` in its device list; the firmware overview of the sync
    keeps the same as ``firmware.needs_upgrade``. The pages read another name, which
    nothing writes, so no device ever showed an update (E464).
    """
    meta = metadata or {}
    said = meta.get("needUpgrade")
    if isinstance(said, bool):
        return said
    firmware = meta.get("firmware")
    return isinstance(firmware, dict) and firmware.get("needs_upgrade") is True
