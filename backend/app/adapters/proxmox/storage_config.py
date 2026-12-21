# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Proxmox storage's configuration as a review compares it."""

from __future__ import annotations

from typing import Any

# Proxmox keeps a storage's content types and node restriction as sets and lists them in
# a different order on each read: the lab's `local` (PVE 9.3.1, 2026-12-08) answered
# "vztmpl,import,backup,iso", then "import,iso,backup,vztmpl". A review that digested the
# raw configuration saw a different storage on every read and refused each deletion of a
# backup archive as "changed since review".
_SET_FIELDS = ("content", "nodes")


def comparable_storage_config(config: dict[str, Any]) -> dict[str, Any]:
    """The configuration with its set-valued fields in one order; nothing else changes."""
    return {
        key: ",".join(sorted(value.split(",")))
        if key in _SET_FIELDS and isinstance(value, str)
        else value
        for key, value in config.items()
    }
