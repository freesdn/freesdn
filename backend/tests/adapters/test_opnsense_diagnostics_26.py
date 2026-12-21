# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense ping and traceroute from the gateway page work on 26.x.

Lab, 26.7 (2026-12-06): both answered 404 (FreeSDN called
``/api/diagnostics/interface/ping`` and ``.../traceroute``, which 26.x does not
have), and the page then showed ``{"error": null}``: the gateway service took the
failure's text from ``message``, where a failed result has none.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from app.adapters.base import AdapterResult
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.modules.firewall.gateway_service import GatewayService


class _Api:
    def __init__(self, ping: dict[str, Any] | None = None, trace: Any = None) -> None:
        self.ping_row = ping or {}
        self.trace = trace
        self.calls: list[tuple[str, Any]] = []

    async def ping(self, host: str, count: int = 3, *, force: bool = False) -> dict[str, Any]:
        self.calls.append(("ping", (host, count)))
        return self.ping_row

    async def traceroute(self, host: str, *, force: bool = False) -> Any:
        self.calls.append(("traceroute", host))
        return self.trace


def _adapter(api: _Api) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api = api  # type: ignore[assignment]
    return adapter


async def test_a_ping_reports_the_jobs_counts_and_times() -> None:
    row = {
        "id": "j",
        "status": "running",
        "send": 3,
        "received": 3,
        "loss": "0.0%",
        "min": 0.04,
        "avg": 0.107,
        "max": 0.221,
        "std-dev": 0.05,
        "last_error": None,
    }
    api = _Api(ping=row)
    result = await _adapter(api).run_ping("192.0.2.10", 50)
    assert result.success, result.error
    assert api.calls == [("ping", ("192.0.2.10", 10))]  # clamped to 10
    assert result.data == {
        "target": "192.0.2.10",
        "packets_sent": 3,
        "packets_received": 3,
        "loss_pct": 0.0,
        "min_ms": 0.04,
        "avg_ms": 0.107,
        "max_ms": 0.221,
        "stddev_ms": 0.05,
        "error": None,
    }


async def test_a_ping_that_could_not_start_says_why() -> None:
    api = _Api(ping={"id": "j", "status": "stopped", "send": None, "last_error": "Unknown host"})
    result = await _adapter(api).run_ping("no-such-host.invalid", 3)
    assert not result.success
    assert result.error == "Ping to no-such-host.invalid failed: Unknown host"


async def test_a_traceroute_lists_its_hops_in_order() -> None:
    trace = {
        "result": "ok",
        "response": {
            "rows": [
                {
                    "address": "10.250.0.1",
                    "ttl": "1",
                    "AS": "AS0",
                    "host": "10.250.0.1",
                    "probes": "0.057 ms",
                },
                {"address": "*", "ttl": "2", "AS": "", "host": "", "probes": "*"},
            ],
            "notice": "traceroute to 192.0.2.1 (192.0.2.1), 64 hops max, 48 byte packets",
        },
    }
    result = await _adapter(_Api(trace=trace)).run_traceroute("192.0.2.1")
    assert result.success, result.error
    assert [h["hop"] for h in result.data["hops"]] == [1, 2]
    assert result.data["hops"][0] == {
        "hop": 1,
        "address": "10.250.0.1",
        "host": "10.250.0.1",
        "as": "AS0",
        "probes": "0.057 ms",
    }
    assert result.data["notice"].startswith("traceroute to 192.0.2.1")


async def test_a_traceroute_with_no_hops_says_why() -> None:
    trace = {
        "result": "ok",
        "response": {"rows": [], "notice": "traceroute: unknown host no-such-host.invalid"},
    }
    result = await _adapter(_Api(trace=trace)).run_traceroute("no-such-host.invalid")
    assert not result.success
    assert result.error == (
        "Traceroute to no-such-host.invalid failed: traceroute: unknown host no-such-host.invalid"
    )


async def test_a_traceroute_without_an_answer_is_a_failure() -> None:
    result = await _adapter(_Api(trace={"errorMessage": "x"})).run_traceroute("192.0.2.1")
    assert not result.success and "no traceroute" in (result.error or "")


class _Ctx:
    def __init__(self, adapter: Any) -> None:
        self.adapter = adapter

    async def __aenter__(self) -> tuple[Any, Any]:
        return SimpleNamespace(id=uuid4(), vendor="opnsense"), self.adapter

    async def __aexit__(self, *exc: Any) -> None:
        return None


async def test_the_gateway_page_shows_the_failures_text(monkeypatch) -> None:
    class _Failing:
        async def run_ping(self, host: str, count: int) -> AdapterResult:
            return AdapterResult.fail("Ping to 192.0.2.10 failed: Unknown host")

        async def run_traceroute(self, host: str) -> AdapterResult:
            return AdapterResult.fail("Traceroute to 192.0.2.10 failed: no hops answered")

    svc = GatewayService.__new__(GatewayService)

    async def adapter_for(gw_id: Any, org_id: Any) -> _Ctx:
        return _Ctx(_Failing())

    monkeypatch.setattr(svc, "_adapter_for", adapter_for, raising=False)
    ping = await svc.run_live_ping(uuid4(), uuid4(), "192.0.2.10", 3)
    assert ping["result"] == {"error": "Ping to 192.0.2.10 failed: Unknown host"}
    trace = await svc.run_live_traceroute(uuid4(), uuid4(), "192.0.2.10")
    assert trace["result"] == {"error": "Traceroute to 192.0.2.10 failed: no hops answered"}


async def test_a_hop_without_an_as_answer_keeps_its_address_not_a_cut_name() -> None:
    # Lab 26.7, traceroute to 1.1.1.1: OPNsense's traceroute.py takes the second
    # word as "[ASnnn]" and cuts its ends; this hop had no AS word, so its name
    # landed there, cut, and "(address)" became the host.
    shifted = {
        "address": "",
        "ttl": "4",
        "AS": "04-191-248-1.lightspeed.miamfl.sbcglobal.ne",
        "host": "(104.191.248.1)",
        "probes": "2.148 ms",
    }
    # The same without a name: the address itself was cut, the first time took
    # the host's place.
    unnamed = {"address": "", "ttl": "5", "AS": "9.167.39.11", "host": "2.950", "probes": "ms"}
    good = {
        "address": "99.167.39.116",
        "ttl": "6",
        "AS": "AS7018",
        "host": "99.167.39.116",
        "probes": "2.950 ms",
    }
    trace = {"result": "ok", "response": {"rows": [shifted, unnamed, good], "notice": ""}}
    result = await _adapter(_Api(trace=trace)).run_traceroute("1.1.1.1")
    assert result.success, result.error
    assert result.data["hops"] == [
        {"hop": 4, "address": "104.191.248.1", "host": None, "as": None, "probes": "2.148 ms"},
        {"hop": 5, "address": None, "host": None, "as": None, "probes": "2.950 ms"},
        {
            "hop": 6,
            "address": "99.167.39.116",
            "host": "99.167.39.116",
            "as": "AS7018",
            "probes": "2.950 ms",
        },
    ]
