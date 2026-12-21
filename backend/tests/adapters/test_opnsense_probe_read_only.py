# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Read-only mode blocks OPNsense writes, not OPNsense ping and traceroute.

The client treats a POST as a read only when its last path segment starts with
a read verb (search, get, list, ...). A ping or traceroute POSTs to paths that do
not, so read-only mode refused them; since force no longer lifts the lock, a
monitor-only install could not ping from OPNsense at all, while MikroTik and
pfSense probes kept working. The probe paths are classified as reads by exact
match, and genuine diagnostics writes such as flushing the ARP table stay
refused.

26.x (lab, 26.7, 2026-12-06): the old ``/api/diagnostics/interface/ping`` and
``.../traceroute`` answer 404. A ping is a job held in memory (``ping/set``, then
``start``/``stop``/``remove`` by its id) and a traceroute runs through
``traceroute/set``; neither touches config.xml.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.adapters.exceptions import AdapterError
from app.adapters.opnsense.client import OPNsenseClient, _is_read_only_post

JOB = "843a3c78-6474-4669-9cb8-acbe8e93ab76"


def _response(body: Any) -> MagicMock:
    response = MagicMock(status_code=200, text="{}")
    response.json.return_value = body
    return response


def _client_with_device(answers: dict[str, Any]) -> OPNsenseClient:
    """A client whose firewall answers each path from ``answers`` (a list there is
    answered in turn)."""
    client = OPNsenseClient(
        host="192.0.2.1", api_key="k", api_secret="s", port=443, verify_ssl=False
    )

    async def request(method: str, url: str, **_: Any) -> MagicMock:
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url
        answer = answers[path]
        if isinstance(answer, list):
            answer = answer.pop(0)
        return _response(answer)

    client._client = AsyncMock()
    client._client.is_closed = False
    client._client.request = AsyncMock(side_effect=request)
    return client


def _paths(client: OPNsenseClient) -> list[str]:
    out = []
    for call in client._client.request.await_args_list:
        url = call.args[1] if len(call.args) > 1 else call.kwargs["url"]
        out.append("/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url)
    return out


def _job(**fields: Any) -> dict[str, Any]:
    return {"rows": [{"id": JOB, "hostname": "192.0.2.10", **fields}]}


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: True)
@patch("app.adapters.opnsense.client.asyncio.sleep", AsyncMock())
async def test_ping_reaches_the_firewall_in_read_only_mode() -> None:
    client = _client_with_device(
        {
            "/api/diagnostics/ping/set": {"result": "ok", "uuid": JOB},
            f"/api/diagnostics/ping/start/{JOB}": {"status": "ok"},
            "/api/diagnostics/ping/searchJobs": [
                _job(status="running", send=1, received=1),
                _job(status="running", send=3, received=3, loss="0.0%"),
            ],
            f"/api/diagnostics/ping/stop/{JOB}": {"status": "ok"},
            f"/api/diagnostics/ping/remove/{JOB}": {"status": "ok"},
        }
    )
    row = await client.ping("192.0.2.10", 3)
    assert (row["send"], row["received"], row["loss"]) == (3, 3, "0.0%")
    assert _paths(client) == [
        "/api/diagnostics/ping/set",
        f"/api/diagnostics/ping/start/{JOB}",
        "/api/diagnostics/ping/searchJobs",
        "/api/diagnostics/ping/searchJobs",
        f"/api/diagnostics/ping/stop/{JOB}",
        f"/api/diagnostics/ping/remove/{JOB}",
    ]


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: False)
@patch("app.adapters.opnsense.client.asyncio.sleep", AsyncMock())
async def test_a_failed_ping_job_stops_at_once_and_is_removed() -> None:
    client = _client_with_device(
        {
            "/api/diagnostics/ping/set": {"result": "ok", "uuid": JOB},
            f"/api/diagnostics/ping/start/{JOB}": {"status": "ok"},
            "/api/diagnostics/ping/searchJobs": [_job(status="stopped", last_error="Unknown host")],
            f"/api/diagnostics/ping/stop/{JOB}": {"status": "ok"},
            f"/api/diagnostics/ping/remove/{JOB}": {"status": "ok"},
        }
    )
    row = await client.ping("no-such-host.invalid", 3)
    assert row["last_error"] == "Unknown host"
    assert _paths(client)[-2:] == [
        f"/api/diagnostics/ping/stop/{JOB}",
        f"/api/diagnostics/ping/remove/{JOB}",
    ]


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: True)
async def test_traceroute_reaches_the_firewall_in_read_only_mode() -> None:
    hops = {"rows": [{"ttl": "1", "address": "192.0.2.1"}], "notice": "traceroute to"}
    client = _client_with_device(
        {"/api/diagnostics/traceroute/set": {"result": "ok", "response": hops}}
    )
    assert (await client.traceroute("192.0.2.10"))["response"] == hops
    sent = client._client.request.await_args.kwargs["json"]
    assert sent == {
        "traceroute": {
            "settings": {"hostname": "192.0.2.10", "ipproto": "inet", "protocol": "icmp"}
        }
    }


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: True)
async def test_a_diagnostics_write_is_still_refused_in_read_only_mode() -> None:
    client = _client_with_device({})
    with pytest.raises(AdapterError, match="ADAPTER_READ_ONLY"):
        await client.flush_arp(force=True)
    client._client.request.assert_not_awaited()


@pytest.mark.parametrize(
    "path",
    [
        "/api/diagnostics/ping/set",
        "/api/diagnostics/traceroute/set",
        f"/api/diagnostics/ping/start/{JOB}",
        f"/api/diagnostics/ping/stop/{JOB}",
        f"/api/diagnostics/ping/remove/{JOB}",
    ],
)
def test_the_probe_paths_are_reads(path: str) -> None:
    assert _is_read_only_post(path) is True


@pytest.mark.parametrize(
    "path",
    [
        "/api/diagnostics/ping/set/extra",
        "/api/diagnostics/ping/start/not-a-job",
        f"/api/diagnostics/ping/start/{JOB}/x",
        f"/api/diagnostics/ping/startX/{JOB}",
        "/api/diagnostics/traceroute/setX",
        "/api/diagnostics/interface/flushArp",
    ],
)
def test_only_the_exact_probe_paths_are_reads(path: str) -> None:
    assert _is_read_only_post(path) is False
