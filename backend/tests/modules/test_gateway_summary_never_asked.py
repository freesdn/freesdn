# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A gateway nobody has reached or read yet is not counted as offline (E1627)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from app.models.core import Organization
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.models import GatewayConnection


async def test_the_summary_tells_offline_from_never_asked(db_session: Any) -> None:
    org = Organization(name="summary", slug=uuid4().hex, is_active=True)
    db_session.add(org)
    await db_session.flush()
    now = datetime.now(UTC)
    states: dict[str, dict[str, Any]] = {
        "online": {"is_online": True, "last_seen_at": now},
        "went away": {"is_online": False, "last_seen_at": now},
        "read once": {"is_online": False, "last_sync_at": now},
        "new": {"is_online": False},
        "new too": {},
    }
    for name, state in states.items():
        db_session.add(
            GatewayConnection(
                id=uuid4(),
                org_id=org.id,
                name=name,
                vendor="opnsense",
                host="192.0.2.5",
                port=443,
                credentials={},
                settings={},
                **state,
            )
        )
    await db_session.flush()

    summary = await GatewayService(db_session).get_summary(org.id)

    counted = ("total_gateways", "online", "offline", "never_asked")
    assert tuple(summary[key] for key in counted) == (5, 1, 2, 2)
