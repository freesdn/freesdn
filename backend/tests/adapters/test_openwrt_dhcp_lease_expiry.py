# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OpenWrt lease's ``expires`` is the seconds it has left, not an epoch time.

``luci-rpc getDHCPLeases`` sends the seconds left (the lab OpenWrt 25.12 box answered
34100), 0 once a lease has run out and ``false`` for a lease that never ends. The
model called it an epoch timestamp and the lease table read it as one: every lease
ended in 1970. The adapter now also reports the seconds left, the end time and an
expired status; ``expires`` stays as the device sent it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app.adapters.openwrt.adapter import OpenWRTAdapter, _lease_expiry


def _adapter(leases: list[dict]) -> OpenWRTAdapter:
    adapter = OpenWRTAdapter(host="192.0.2.1", username="root", password="x")
    adapter._api = SimpleNamespace(  # type: ignore[assignment]
        get_dhcp_leases=AsyncMock(return_value={"dhcp_leases": leases, "dhcp6_leases": []})
    )
    return adapter


async def test_a_lease_reports_seconds_left_end_time_and_status() -> None:
    before = datetime.now(UTC)
    result = await _adapter(
        [
            {
                "hostname": "laptop",
                "ipaddr": "192.0.2.10",
                "macaddr": "02:00:00:00:00:0a",
                "expires": 34100,
            },
            {
                "hostname": "gone",
                "ipaddr": "192.0.2.11",
                "macaddr": "02:00:00:00:00:0b",
                "expires": 0,
            },
            {
                "hostname": "forever",
                "ipaddr": "192.0.2.12",
                "macaddr": "02:00:00:00:00:0c",
                "expires": False,
            },
        ]
    ).get_dhcp_leases()
    assert result.success
    live, gone, forever = result.data["leases"]

    assert live["expires"] == 34100
    assert live["expires_in"] == 34100
    assert live["status"] == "active"
    ends = datetime.fromisoformat(live["expires_at"])
    assert before + timedelta(seconds=34100) <= ends <= datetime.now(UTC) + timedelta(seconds=34100)

    assert gone["status"] == "expired"
    assert gone["expires_in"] == 0
    assert gone["expires_at"] is None

    assert forever["expires"] is False
    assert forever["status"] == "active"
    assert forever["expires_in"] is None
    assert forever["expires_at"] is None


def test_odd_values_are_unknown_not_errors() -> None:
    now = datetime.now(UTC)
    assert _lease_expiry(None, now) == ("active", None, None)
    assert _lease_expiry("soon", now) == ("active", None, None)
    assert _lease_expiry(True, now) == ("active", None, None)
    assert _lease_expiry("60", now)[1] == 60
