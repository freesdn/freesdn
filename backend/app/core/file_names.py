# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The time in the name of a file that somebody downloads."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_stamp(when: datetime | None = None) -> str:
    """``20261231_090102Z``: now, or ``when``, in UTC. The Z says so: without it people took
    the time for their own."""
    if when is None:
        when = datetime.now(UTC)
    elif when.tzinfo is not None:
        when = when.astimezone(UTC)
    return when.strftime("%Y%m%d_%H%M%SZ")
