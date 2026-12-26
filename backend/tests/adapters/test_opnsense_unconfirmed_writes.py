# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A write OPNsense does not confirm is not taken as done (E1415).

The parser refuses ``failed`` and ``not found``. An empty object, or another word, was
taken as done for rules, NAT, DNS, DHCP, routes, the shaper, cron and VLANs.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.opnsense.client import OPNsenseClient, OPNsenseUnsettledWriteError

_ID = "3f1c0c6e-0a4b-4a55-9d0a-6a3b1f1f0a11"

_WRITES = {
    "rule added": lambda c: c.add_firewall_rule({"action": "pass"}, force=True),
    "rule deleted": lambda c: c.delete_firewall_rule(_ID, force=True),
    "alias added": lambda c: c.add_alias({"name": "a"}, force=True),
    "pipe added": lambda c: c.add_shaper_pipe({"bandwidth": "10"}, force=True),
    "vlan added": lambda c: c.add_vlan_item({"tag": "10"}, force=True),
    "vlan deleted": lambda c: c.delete_vlan_item(_ID, force=True),
}


def _client(answer: Any) -> OPNsenseClient:
    client = OPNsenseClient("192.0.2.1", "key", "secret")
    client._request = AsyncMock(return_value=answer)  # type: ignore[method-assign]
    return client


@pytest.mark.parametrize("answer", [{}, [], {"result": "pending"}, {"status": 0}])
@pytest.mark.parametrize("write", _WRITES.values(), ids=_WRITES)
async def test_an_answer_that_confirms_nothing_is_unclear(write: Any, answer: Any) -> None:
    with pytest.raises(OPNsenseUnsettledWriteError, match="check the device"):
        await write(_client(answer))


@pytest.mark.parametrize("answer", [{"result": "saved", "uuid": _ID}, {"result": "deleted"}])
async def test_a_confirmed_write_is_handed_on(answer: dict[str, str]) -> None:
    assert await _WRITES["rule added"](_client(answer)) == answer


async def test_a_question_is_not_judged() -> None:
    assert await _client({}).post("/api/firewall/filter/searchRule") == {}
