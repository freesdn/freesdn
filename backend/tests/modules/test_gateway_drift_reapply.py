# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
""" "Reapply" on a drift event puts the missing resource back.

Only a VLAN event scheduled its VLAN's re-distribution. A brain's missing DHCP scope
event scheduled nothing: the event was marked fixed and the router stayed without its
scope. The distribution engine makes the brain's DHCP scope with the VLAN, so a DHCP
scope event now re-runs the distribution of the VLAN the scope belongs to.

What nothing can put back is refused, and the event stays open (E114): a DNS record, a
VLAN that is gone, or one whose distribution would be refused was marked fixed with
nothing sent.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.modules.gateway.api import drift_api
from app.modules.gateway.models import DriftResolution, NetworkRole
from app.modules.gateway.services.drift_service import DriftService
from app.modules.gateway.tasks import distribution_tasks
from app.services.adapter_staging import AdapterStagingService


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

    async def scalar(self, _stmt: Any) -> Any:
        return self._rows.pop(0) if self._rows else None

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


#: The site's role map, with a gateway to send to and nothing the engine refuses.
ROLES = SimpleNamespace(
    assignments=[
        SimpleNamespace(
            role=NetworkRole.LIMB, device_type="gateway", device_id=uuid4(), suppress_dhcp=False
        )
    ]
)


def _vlan(site: Any) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(), site_id=site, organization_id=uuid4(), vlan_id=40, name="iot"
    )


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
    vlan = _vlan(site)
    scope = SimpleNamespace(id=uuid4(), site_id=site, vlan_id=vlan.id)
    event = _event("dhcp_scope", site, scope.id)
    done = await DriftService(_DB(event, scope, vlan, ROLES)).resolve_event(
        event.id, "reapply", user
    )
    assert done.resolution == DriftResolution.MANUALLY_FIXED
    assert scheduled == [(str(vlan.id), str(site), str(user))]


async def test_a_missing_scope_of_a_vlans_own_range_re_runs_it_too(scheduled) -> None:
    """Such an event names the VLAN: there is no scope record."""
    site = uuid4()
    vlan = _vlan(site)
    event = _event("dhcp_scope", site, vlan.id)
    await DriftService(_DB(event, None, vlan, ROLES)).resolve_event(event.id, "reapply")
    assert scheduled == [(str(vlan.id), str(site), None)]


async def test_a_missing_vlan_still_re_runs_its_distribution(scheduled) -> None:
    site = uuid4()
    vlan = _vlan(site)
    event = _event("vlan", site, vlan.id)
    await DriftService(_DB(event, vlan, ROLES)).resolve_event(event.id, "reapply")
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
    with pytest.raises(ValueError, match="cannot put this back.*stays open"):
        await DriftService(_DB(*rows)).resolve_event(event.id, "reapply")
    assert (scheduled, event.resolution, event.resolved_at) == ([], "pending", None)


async def test_other_resources_cannot_be_put_back(scheduled) -> None:
    """E114: a DNS record's event was marked fixed."""
    event = _event("dns_record", uuid4(), uuid4())
    db = _DB(event)
    with pytest.raises(ValueError, match="cannot put this back.*stays open"):
        await DriftService(db).resolve_event(event.id, "reapply")
    assert (scheduled, db.asked, event.resolution) == ([], 1, "pending")


async def test_dhcp_a_rule_keeps_off_cannot_be_put_back(scheduled) -> None:
    """E114: this event names no resource at all."""
    event = _event("dhcp", uuid4(), None)
    with pytest.raises(ValueError, match="cannot put this back"):
        await DriftService(_DB(event)).resolve_event(event.id, "reapply")
    assert (scheduled, event.resolution) == ([], "pending")


def _roles(role: str, device_type: str = "gateway") -> SimpleNamespace:
    return SimpleNamespace(
        assignments=[
            SimpleNamespace(
                role=role,
                device_type=device_type,
                controller_id=uuid4(),
                gateway_id=uuid4(),
                id=uuid4(),
            )
        ]
    )


@pytest.mark.parametrize(
    ("roles", "why"),
    [
        (None, "no role map"),
        (_roles(NetworkRole.BRAIN), "no address range"),
        (_roles(NetworkRole.LIMB, "controller"), "controller"),
    ],
)
async def test_a_distribution_that_would_be_refused_is_refused_here(scheduled, roles, why) -> None:
    """E114: the run is a background task, so its refusal reached nobody."""
    site = uuid4()
    vlan = SimpleNamespace(
        id=uuid4(),
        site_id=site,
        vlan_id=78,
        subnet="10.252.78.0/24",
        gateway_ip="10.252.78.1",
        dhcp_enabled=True,
        dhcp_range_start=None,
        dhcp_range_end=None,
        dhcp_dns_servers=[],
        dhcp_domain=None,
        dhcp_lease_time=86400,
    )
    event = _event("vlan", site, vlan.id)
    with pytest.raises(ValueError, match=f"(?s){why}.*stays open"):
        await DriftService(_DB(event, vlan, roles)).resolve_event(event.id, "reapply")
    assert (scheduled, event.resolution) == ([], "pending")


async def test_a_distribution_that_cannot_be_queued_leaves_the_event_open(monkeypatch) -> None:
    """E114: the broker did not answer; it was logged, and the event marked fixed."""

    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("broker down")

    monkeypatch.setattr(distribution_tasks.execute_distribution, "delay", refuse)
    site = uuid4()
    vlan = _vlan(site)
    event = _event("vlan", site, vlan.id)
    with pytest.raises(ValueError, match="could not be started.*stays open"):
        await DriftService(_DB(event, vlan, ROLES)).resolve_event(event.id, "reapply")
    assert (event.resolution, event.resolved_at) == ("pending", None)


@pytest.mark.parametrize(("there", "code"), [(True, 409), (False, 404)])
async def test_a_refused_reapply_is_a_conflict_not_a_missing_event(
    monkeypatch, there: bool, code: int
) -> None:
    """Review of E114: the page was told 404 about an event it shows, which stays open."""
    monkeypatch.setattr(AdapterStagingService, "read_only_now", AsyncMock(return_value=False))
    event = _event("dns_record", uuid4(), uuid4())
    with pytest.raises(HTTPException) as refused:
        await drift_api.resolve_drift_event(
            event.id,
            body=SimpleNamespace(resolution="reapply"),
            current_user=SimpleNamespace(
                id=uuid4(), organization_id=uuid4(), has_permission=lambda _permission: True
            ),
            svc=DriftService(_DB(event if there else None)),
        )
    assert refused.value.status_code == code
    assert ("stays open" if there else "not found") in str(refused.value.detail)
