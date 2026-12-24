# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The record of a change made on a gateway page whose load cut FreeSDN off: it is saved on
the OPNsense and does not run (``opnsense_waiting_loads``)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from app.adapters.opnsense.client import LOAD_RUNS_PREVIOUS
from app.models.staging import AdapterPendingChange

#: What a refusal calls it.
HELD_RULE = "direct.gateway.firewall_rule create of "


def left_behind(
    org_id: UUID,
    gateway_id: UUID,
    *,
    resolved: bool,
    feature: str = "direct.gateway.firewall_rule",
    operation: str = "create",
    restore_point: str | None = "config-1796474000.0001.xml",
    item: str | None = None,
    minutes_ago: int = 0,
    outcome: str = LOAD_RUNS_PREVIOUS,
) -> AdapterPendingChange:
    """Such a record; ``resolved``: a person resolved its alert."""
    record: dict[str, Any] = {
        "gateway_id": str(gateway_id),
        "load": "opnsense.firewall.apply",
        "feature": feature,
        "saved_at": (datetime.now(UTC) - timedelta(minutes=minutes_ago)).isoformat(),
        "restore_point": restore_point,
        "uuid": item or str(uuid4()),
        "outcome": outcome,
    }
    if resolved:
        record["settled"] = "resolved"
    return AdapterPendingChange(
        id=uuid4(),
        organization_id=org_id,
        feature=feature,
        operation=operation,
        payload={"gateway_id": str(gateway_id), "cut_off": record},
        status="failed",
    )
