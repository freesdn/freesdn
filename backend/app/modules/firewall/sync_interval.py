# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Firewall Gateway Sync Interval
========================================

A gateway's own sync interval as the scheduled sync keeps it.
"""

from typing import Annotated

from pydantic import AfterValidator, Field

from app.core.config import settings

#: Hard floor under any configuration: a full gateway sync is a dozen API calls.
_HARD_FLOOR_SECONDS = 300


def interval_that_applies(seconds: int) -> int:
    """``seconds``, raised to the floor the scheduled sync keeps (E569): 30 was accepted
    and shown while the gateway was synced every 1800."""
    return max(seconds, _HARD_FLOOR_SECONDS, settings.GATEWAY_SYNC_MIN_INTERVAL_SECONDS)


#: The interval in a request: saved as it applies.
GatewaySyncInterval = Annotated[
    int,
    Field(
        ge=30,
        le=86400,
        description=(
            "Seconds between two scheduled syncs of this gateway. The server's floor "
            "(GATEWAY_SYNC_MIN_INTERVAL_SECONDS, 1800 unless changed) applies: a lower value "
            "is raised to it when it is saved, and shown as it applies."
        ),
    ),
    AfterValidator(interval_that_applies),
]
