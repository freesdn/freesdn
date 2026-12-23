# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Starting a scrub on TrueNAS starts one.

FreeSDN's staged "start scrub" called ``pool.scrub.run``: on TrueNAS 25.10 that
is the scheduler's call, not a job, and it scrubs only when the last scrub is
older than its threshold (35 days). On the lab TrueNAS 25.10.8 (2026-12-07) it
answered null on a new pool and no scrub ran, while FreeSDN reported
``scrub_started`` (the old code read null as "queued"). The operator's call is
``pool.scrub.scrub(name, "START")``, a job: it answered job 85, which finished
with the pool's scan at SCRUB FINISHED, 0 errors (recorded in
``truenas/ws_write_mirror_lifecycle``).

A refusal comes in that job too (E264): the call answers a job id, and the job fails at
once ("Scrub is already running", no such pool). FreeSDN looked at the id only and
reported ``scrub_started``. It now looks at the job for a moment.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.apply_context import counting_device_writes
from app.adapters.truenas import ws_client
from app.adapters.truenas.client import TrueNASAPIError
from app.adapters.truenas.ws_client import TrueNASWSClient


async def test_a_scrub_is_started_with_the_operator_call() -> None:
    """``pool.scrub.run`` is the scheduler's call (no job; it scrubs only when the
    last scrub is over 35 days old): on the lab TrueNAS 25.10.8 it answered null on
    a new pool and nothing ran, while FreeSDN said the scrub had started."""
    client = TrueNASWSClient("nas.lab", api_key="k")
    sent: list[tuple[str, list[Any]]] = []

    async def _call(method: str, params: list[Any]) -> Any:
        sent.append((method, params))
        return 52 if method == "pool.scrub.scrub" else [{"id": 52, "state": "SUCCESS"}]

    client._call = _call  # type: ignore[method-assign]
    assert await client.start_scrub("tank") == 52
    assert sent[0] == ("pool.scrub.scrub", ["tank", "START"])
    assert [method for method, _ in sent[1:]] == ["core.get_jobs"]


async def test_no_job_is_no_scrub() -> None:
    client = TrueNASWSClient("nas.lab", api_key="k")

    async def _call(method: str, params: list[Any]) -> Any:
        return None

    client._call = _call  # type: ignore[method-assign]
    with pytest.raises(TrueNASAPIError, match="started no scrub on tank"):
        await client.start_scrub("tank")


def _client(monkeypatch: pytest.MonkeyPatch, jobs: Any) -> TrueNASWSClient:
    """A client whose scrub answers job 52 and whose job list answers ``jobs``."""
    monkeypatch.setattr(ws_client, "SCRUB_REFUSAL_WAIT_SEC", 0.02, raising=False)
    monkeypatch.setattr(ws_client, "JOB_POLL_INTERVAL_SEC", 0.01)
    client = TrueNASWSClient("nas.lab", api_key="k")

    async def _call(method: str, params: list[Any]) -> Any:
        if method == "pool.scrub.scrub":
            return 52
        if isinstance(jobs, Exception):
            raise jobs
        return jobs

    client._call = _call  # type: ignore[method-assign]
    return client


async def test_a_scrub_refused_in_its_job_is_not_started(monkeypatch: pytest.MonkeyPatch) -> None:
    """E264: the job id alone was reported as a started scrub."""
    refused = [{"id": 52, "state": "FAILED", "error": "[EBUSY] Scrub is already running on tank"}]
    with pytest.raises(TrueNASAPIError, match="did not scrub tank: .*already running"):
        await _client(monkeypatch, refused).start_scrub("tank")


async def test_a_scrub_that_is_still_running_is_started(monkeypatch: pytest.MonkeyPatch) -> None:
    """A real scrub runs for hours: the apply does not wait for it."""
    running = [{"id": 52, "state": "RUNNING"}]
    assert await _client(monkeypatch, running).start_scrub("tank") == 52


async def test_an_unread_job_does_not_undo_the_start(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scrub was sent and answered; only its job could not be read."""
    lost = TrueNASAPIError("socket closed")
    assert await _client(monkeypatch, lost).start_scrub("tank") == 52


async def test_a_refused_scrub_counts_as_a_write_that_made_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E264: the staged change reads "failed", not "may have been made"."""
    monkeypatch.setattr(ws_client, "SCRUB_REFUSAL_WAIT_SEC", 0.02, raising=False)
    client = TrueNASWSClient("nas.lab", api_key="k")

    async def _uncounted(method: str, params: list[Any]) -> Any:
        if method == "pool.scrub.scrub":
            return 52
        return [{"id": 52, "state": "FAILED", "error": "busy"}]

    client._call_uncounted = _uncounted  # type: ignore[method-assign]
    with counting_device_writes() as ledger, pytest.raises(TrueNASAPIError):
        await client.start_scrub("tank")
    assert (ledger.accepted, ledger.refused) == (0, 1)
