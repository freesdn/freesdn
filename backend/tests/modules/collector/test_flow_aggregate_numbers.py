# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Flow totals reach the client as numbers.

Found with the lab OPNsense exporting NetFlow (2026-12-10): top-talkers answered
``"bytes_in": "56695"`` beside ``"bytes_out": 0``. Postgres returns SUM() over a
bigint column as numeric, the endpoint passed the Decimal through, and the JSON
reply wrote it as a string. The rows below are what the database hands back.
"""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

from pydantic import TypeAdapter

from app.core.dependencies import CurrentUser
from app.models.core import User
from app.modules.collector.api import protocol_breakdown, top_talkers


class _DB:
    def __init__(self, rows):
        self._rows = rows

    async def execute(self, *_a, **_k):
        result = MagicMock()
        result.all.return_value = self._rows
        return result


def _user() -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["collector.flows.read"], accessible_site_ids=set())


def _as_json(body: dict[str, Any]) -> dict[str, Any]:
    """The reply as FastAPI writes it for a ``dict[str, Any]`` return type."""
    return json.loads(TypeAdapter(dict[str, Any]).dump_json(body))


async def test_top_talkers_are_numbers():
    rows = [("10.250.0.11", Decimal("56695"), Decimal("0"), Decimal("94"), 5)]
    body = _as_json(await top_talkers(_user(), _DB(rows), hours=1, limit=10, sort_by="bytes"))
    talker = body["top_talkers"][0]
    assert talker == {
        "source_ip": "10.250.0.11",
        "bytes_in": 56695,
        "bytes_out": 0,
        "total_bytes": 56695,
        "packets": 94,
        "flow_count": 5,
    }


async def test_protocol_breakdown_is_numbers():
    rows = [(6, Decimal("86974"), Decimal("220"), 16)]
    body = _as_json(await protocol_breakdown(_user(), _DB(rows), hours=1))
    assert body["breakdown"][0] == {
        "protocol": 6,
        "protocol_name": "TCP",
        "total_bytes": 86974,
        "total_packets": 220,
        "flow_count": 16,
    }
