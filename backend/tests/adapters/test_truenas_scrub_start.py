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
"""

from __future__ import annotations

from typing import Any

import pytest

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
        return 52

    client._call = _call  # type: ignore[method-assign]
    assert await client.start_scrub("tank") == 52
    assert sent == [("pool.scrub.scrub", ["tank", "START"])]


async def test_no_job_is_no_scrub() -> None:
    client = TrueNASWSClient("nas.lab", api_key="k")

    async def _call(method: str, params: list[Any]) -> Any:
        return None

    client._call = _call  # type: ignore[method-assign]
    with pytest.raises(TrueNASAPIError, match="started no scrub on tank"):
        await client.start_scrub("tank")
