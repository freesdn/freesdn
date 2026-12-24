# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik logs: the router's newest entries first, and the firewall log.

Found on the lab CHR (RouterOS 7.25.2, 2026-12-06): FreeSDN asked ``GET /rest/log`` with
``.query=.id<=500``, which a GET reads as a filter on a field named ``.query``, so the
answer was always empty; the gateway page's call also failed (``get_system_log()`` took
no limit) and there was no firewall log. RouterOS lists its in-memory log oldest first;
firewall rules with logging on write to it under the ``firewall`` topic.

The cassette test replays a recording from the lab CHR with a throwaway logging rule
(``~/lab-proof/chr_log_rule.py up|down`` on the build host); record with
``TESTFILE=tests/adapters/test_mikrotik_logs.py ~/rec_mk.sh <test name>``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qs, urlsplit

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikClient
from tests.adapters._cassette_adapter import cassette_adapter
from tests.fixtures_harness import use_cassette

LOG = [
    {".id": "*0", "time": "2026-12-04 03:36:00", "topics": "system,info", "message": "a"},
    {".id": "*1", "time": "2026-12-05 01:50:12", "topics": "firewall,info", "message": "b"},
    {".id": "*2", "time": "2026-12-06 23:58:55", "topics": "system,info,account", "message": "c"},
    {".id": "*3", "time": "2026-12-07 00:08:40", "topics": "firewall,info", "message": "d"},
    {".id": "*4", "time": "2026-12-07 00:08:41", "topics": "nofirewall,info", "message": "e"},
]


def _client(body: Any) -> tuple[MikroTikClient, AsyncMock]:
    c = MikroTikClient(host="192.0.2.1", username="u", password="p", port=80, use_ssl=False)
    resp = MagicMock(status_code=200, text="x")
    resp.json.return_value = body
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=resp)
    c._client = http
    return c, http.request


async def test_the_log_comes_newest_first_without_a_query() -> None:
    c, request = _client(LOG)
    rows = await c.get_logs(limit=3)
    assert [row["message"] for row in rows] == ["e", "d", "c"]
    asked = urlsplit(request.await_args.args[1])
    assert asked.path == "/rest/log"
    assert parse_qs(asked.query) == {".proplist": [".id,time,topics,message"]}


async def test_the_firewall_log_is_the_firewall_topic() -> None:
    c, _ = _client(LOG)
    rows = await c.get_logs(limit=10, topic="firewall")
    assert [row["message"] for row in rows] == ["d", "b"]  # not "nofirewall"


async def test_the_limit_is_bounded() -> None:
    c, _ = _client(LOG)
    assert len(await c.get_logs(limit=0)) == 1
    assert len(await c.get_logs(limit=10_000)) == len(LOG)


async def test_the_adapter_reads_both_logs_with_a_limit() -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    adapter._api = MagicMock()
    adapter._api.get_logs = AsyncMock(return_value=[])
    assert (await adapter.get_system_log(200)).success
    assert adapter._api.get_logs.await_args.kwargs == {"limit": 200}
    assert (await adapter.get_firewall_log(50)).success
    assert adapter._api.get_logs.await_args.kwargs == {"limit": 50, "topic": "firewall"}


async def _adapter():
    return await cassette_adapter(
        "mikrotik",
        host="mikrotik.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )


async def test_logs_from_the_lab_chr_replay() -> None:
    """The lab CHR's log with a throwaway input rule logging ICMP (prefix
    ``fsdn-log-test``) after a few pings: the system log's newest five entries, newest
    first, and the firewall log holding only the rule's entries."""
    with use_cassette("mikrotik/logs_newest_first", verify_ssl=False):
        async with await _adapter() as adapter:
            system = await adapter.get_system_log(5)
            firewall = await adapter.get_firewall_log(5)
    assert system.success and firewall.success, (system.error, firewall.error)
    assert 1 <= len(system.data) <= 5
    times = [row["time"] for row in system.data]
    assert times == sorted(times, reverse=True)
    assert firewall.data, "the logging rule wrote nothing"
    assert all("firewall" in row["topics"].split(",") for row in firewall.data)
    assert all("fsdn-log-test" in row["message"] for row in firewall.data)
    stamps = [row["time"] for row in firewall.data]
    assert stamps == sorted(stamps, reverse=True)
