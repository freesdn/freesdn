# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
""" "Reapply" on a drift event puts the missing resource back.

Only a VLAN event scheduled its VLAN's re-distribution. A brain's missing DHCP scope
event scheduled nothing: the event was marked fixed and the router stayed without its
scope. The distribution engine makes the brain's DHCP scope with the VLAN, so a DHCP
scope event now re-runs the distribution of the VLAN the scope belongs to.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.modules.gateway.models import DriftResolution
from app.modules.gateway.services.drift_service import DriftService
from app.modules.gateway.tasks import distribution_tasks


class _Result:
    def __init__(self, row: Any) -> None:
        self._row = row

    def scalar_one_or_none(self) -> Any:
        return self._row


class _DB:
    """Answers each ``execute`` with the next row, in the order the service asks."""

    def __init__(self, *rows: Any) -> None:
        self._rows = list(rows)
        self.asked = 0

    async def execute(self, _stmt: Any) -> _Result:
        self.asked += 1
        return _Result(self._rows.pop(0) if self._rows else None)

    async def flush(self) -> None:
        return None

    async def refresh(self, _row: Any) -> None:
        return None


@pytest.fixture
def scheduled(monkeypatch) -> list[tuple[Any, ...]]:
    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(
        distribution_tasks.execute_distribution,
        "delay",
        lambda *args, **kwargs: calls.append((*args, kwargs.get("triggered_by"))),
    )
    return calls


def _event(resource_type: str, site_id, resource_id) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        site_id=site_id,
        resource_type=resource_type,
        resource_id=resource_id,
        drift_type="resource_missing",
        resolution="pending",
        resolved_at=None,
        resolved_by=None,
    )


async def test_a_missing_dhcp_scope_re_runs_its_vlans_distribution(scheduled) -> None:
    site, user = uuid4(), uuid4()
    vlan = SimpleNamespace(id=uuid4(), site_id=site)
    scope = SimpleNamespace(id=uuid4(), site_id=site, vlan_id=vlan.id)
    event = _event("dhcp_scope", site, scope.id)
    done = await DriftService(_DB(event, scope, vlan)).resolve_event(event.id, "reapply", user)
    assert done.resolution == DriftResolution.MANUALLY_FIXED
    assert scheduled == [(str(vlan.id), str(site), str(user))]


async def test_a_missing_vlan_still_re_runs_its_distribution(scheduled) -> None:
    site = uuid4()
    vlan = SimpleNamespace(id=uuid4(), site_id=site)
    event = _event("vlan", site, vlan.id)
    await DriftService(_DB(event, vlan)).resolve_event(event.id, "reapply")
    assert scheduled == [(str(vlan.id), str(site), None)]


@pytest.mark.parametrize(
    "case", ["scope gone", "vlan gone", "scope of another site", "vlan of another site"]
)
async def test_nothing_is_scheduled_for_what_is_gone_or_elsewhere(scheduled, case) -> None:
    site, other = uuid4(), uuid4()
    vlan = SimpleNamespace(id=uuid4(), site_id=other if case == "vlan of another site" else site)
    scope = SimpleNamespace(
        id=uuid4(), site_id=other if case == "scope of another site" else site, vlan_id=vlan.id
    )
    event = _event("dhcp_scope", site, scope.id)
    rows = {
        "scope gone": (event, None),
        "vlan gone": (event, scope, None),
    }.get(case, (event, scope, vlan))
    await DriftService(_DB(*rows)).resolve_event(event.id, "reapply")
    assert scheduled == []


async def test_other_resources_ask_for_no_vlan(scheduled) -> None:
    event = _event("dns_record", uuid4(), uuid4())
    db = _DB(event)
    await DriftService(db).resolve_event(event.id, "reapply")
    assert (scheduled, db.asked) == ([], 1)
