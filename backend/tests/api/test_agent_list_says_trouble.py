# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1264: the list of agents said only "Online" for one whose clock is hours off or whose
listeners do not run; that stood on the agent's own page alone."""

from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.api.v1.endpoints.agents import _agent_to_summary


@pytest.mark.parametrize(
    ("capabilities", "expected"),
    [
        ({"listeners_down": [{"name": "snmp_trap", "reason": "Port 162 is in use"}]}, True),
        ({"clock_offset_seconds": -7500}, True),
        ({"scan_types": ["arp"], "listeners_down": []}, False),
        ({}, False),
        (None, False),
    ],
    ids=["listener", "clock", "all runs", "nothing said", "nothing stored"],
)
def test_the_list_says_that_an_agent_needs_a_look(capabilities, expected) -> None:
    agent = SimpleNamespace(
        id=uuid4(),
        name="Branch office",
        agent_type="site",
        status="online",
        last_ip="192.0.2.10",
        last_heartbeat=None,
        site_id=None,
        site=None,
        is_approved=True,
        is_enabled=True,
        capabilities=capabilities,
    )

    assert _agent_to_summary(agent).needs_attention is expected
