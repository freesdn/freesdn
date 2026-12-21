# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An event the upgrade boundary refuses is counted under the reason it was refused for.

A database that could not say when this installation's durable runs began refuses a new
event too (``_made_before_runs_began`` answers None), and that event was counted in
``freesdn_automation_events_not_run_total`` as made before the runs began: an outage read
as old events (12-17 review of c80, E40).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest

from app.core.metrics import automation_events_not_run_total
from app.services.automation import _PersistentAutomationEngine


@pytest.mark.parametrize(
    ("answer", "reason", "other"),
    [
        pytest.param(None, "database_unavailable", "before_runs_began", id="cannot say"),
        pytest.param(True, "before_runs_began", "database_unavailable", id="made before"),
    ],
)
async def test_an_event_refused_at_the_boundary_is_counted_for_its_reason(
    monkeypatch: pytest.MonkeyPatch, answer: bool | None, reason: str, other: str
) -> None:
    runtime = _PersistentAutomationEngine()

    async def boundary(_made: datetime) -> bool | None:
        return answer

    async def no_rules(*_args: Any, **_kwargs: Any) -> list[Any]:
        raise AssertionError("an event refused at the boundary reads no rules")

    monkeypatch.setattr(runtime, "_made_before_runs_began", boundary)
    monkeypatch.setattr(runtime, "_event_rules", no_rules)
    counted = automation_events_not_run_total.labels(reason=reason)
    not_counted = automation_events_not_run_total.labels(reason=other)
    before = (counted._value.get(), not_counted._value.get())

    runs = await runtime.process_event(
        "device.up",
        {"device": "sw1"},
        event_id="event-" + uuid4().hex,
        event_org_id=str(uuid4()),
        event_time=datetime.now(UTC),
    )

    assert runs == []
    assert (counted._value.get() - before[0], not_counted._value.get() - before[1]) == (1, 0)
