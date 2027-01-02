# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A distribution that waited is checked again before anything is sent.

E1338: a second run of a site waits for the first one's lock, for minutes maybe, and went on
with the VLAN and the roles it had read before. E1339: one that waits in the queue asked
neither the module's switch nor the rights of its user again. E1340: a resolved drift event
could be resolved again, which queued another distribution. E1337: an empty list of VLANs
meant every VLAN.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import select, update

from app.models.core import User, UserSiteAccess
from app.modules.gateway.api.reconciliation_api import DistributeRequest
from app.modules.gateway.models import (
    CanonicalVLAN,
    DistributionRecord,
    DriftEvent,
    SiteRoleAssignment,
    SiteRoleMap,
)
from app.modules.gateway.services.distribution_service import DistributionService
from app.modules.gateway.tasks import distribution_tasks
from app.modules.models import OrganizationModule
from tests.modules.test_gateway_mikrotik_lockout import _Box, _records, _trigger
from tests.modules.test_gateway_mikrotik_lockout import page as page
from tests.modules.test_gateway_mikrotik_lockout import router as router


@pytest.mark.parametrize("what", ["vlan", "deleted", "role"])
async def test_what_changed_while_it_waited_is_not_sent_as_it_was(
    page: SimpleNamespace, router: _Box, db_session: Any, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    roles = SiteRoleMap(organization_id=page.org.id, site_id=page.site.id)
    db_session.add(roles)
    await db_session.flush()
    db_session.add(SiteRoleAssignment(role_map_id=roles.id, gateway_id=page.gw.id, role="brain"))
    await db_session.commit()
    lock = DistributionService._site_lock

    @asynccontextmanager
    async def waited(self: Any, *args: Any) -> Any:
        async with lock(self, *args):
            changes = {
                "vlan": update(CanonicalVLAN).values(name="cameras", updated_at=_later()),
                "deleted": update(CanonicalVLAN).values(deleted_at=_later()),
                "role": update(SiteRoleAssignment).values(updated_at=_later()),
            }
            await self.db.execute(
                changes[what].execution_options(synchronize_session=False)
            )
            yield

    monkeypatch.setattr(DistributionService, "_site_lock", waited)
    reply = await _trigger(page)

    assert reply.status_code == 400, reply.text
    assert "changed while another distribution" in reply.text
    assert router.writes == []
    assert await _records(db_session) == 0


def _later() -> Any:
    from datetime import UTC, datetime, timedelta

    return datetime.now(UTC) + timedelta(seconds=5)


async def _asker(db: Any, page: SimpleNamespace, role: str, level: str | None) -> User:
    user = User(
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="x",
        organization_id=page.org.id,
        role=role,
        is_active=level != "gone",
    )
    db.add(user)
    await db.flush()
    if level == "write":
        db.add(UserSiteAccess(user_id=user.id, site_id=page.site.id, access_level=level))
    await db.commit()
    return user


@pytest.mark.parametrize(
    ("role", "level", "said"),
    [
        ("org_admin", None, None),
        ("site_admin", "write", "may no longer start one here"),
        ("viewer", None, "may no longer start one here"),
        ("org_admin", "gone", "no longer active"),
        ("org_admin", "module off", "Firewall module was switched off"),
    ],
)
async def test_a_queued_one_asks_for_the_rights_again(
    page: SimpleNamespace,
    router: _Box,
    db_session: Any,
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    level: str | None,
    said: str | None,
) -> None:
    user = await _asker(db_session, page, role, level)
    if level == "module off":
        db_session.add(
            OrganizationModule(
                organization_id=page.org.id, module_id="firewall", is_enabled=False
            )
        )
        await db_session.commit()

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: Any) -> None: ...

    monkeypatch.setattr(distribution_tasks, "AsyncSessionLocal", _Session)
    out = await distribution_tasks._execute_distribution(
        str(page.vlan.id), str(page.site.id), str(user.id), uuid4().hex
    )

    (record,) = (await db_session.scalars(select(DistributionRecord))).all()
    if said is None:
        assert out["status"] == "completed", record.error_message
        assert "add_vlan_interface" in router.names()
        return
    assert out["status"] == "failed"
    assert said in record.error_message
    assert router.writes == []


async def test_an_event_is_resolved_once(
    page: SimpleNamespace, router: _Box, db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[Any] = []
    monkeypatch.setattr(
        distribution_tasks.execute_distribution, "delay", lambda *a, **_kw: started.append(a)
    )
    event = DriftEvent(
        organization_id=page.org.id,
        site_id=page.site.id,
        device_id=page.gw.id,
        drift_type="missing",
        resource_type="vlan",
        resource_id=page.vlan.id,
        severity="high",
        message="VLAN 40 is gone",
    )
    db_session.add(event)
    await db_session.commit()
    url = f"/drift/events/{event.id}/resolve"

    first = await page.client.post(url, json={"resolution": "reapply"})
    assert first.status_code == 200, first.text
    for again in ("reapply", "ignore"):
        second = await page.client.post(url, json={"resolution": again})
        assert second.status_code == 409, second.text
        assert "already resolved" in second.text
    assert len(started) == 1


@pytest.mark.parametrize(
    "meanwhile", ["nothing", "found again", "found again and accepted", "ignored"]
)
async def test_an_event_whose_run_put_nothing_back_is_open_again(
    page: SimpleNamespace, router: _Box, db_session: Any, monkeypatch: pytest.MonkeyPatch,
    meanwhile: str,
) -> None:
    """E1806: "reapply" closed the event when the run was queued, and it stayed closed when
    the run failed, until the next check."""
    asked: list[dict[str, Any]] = []
    monkeypatch.setattr(
        distribution_tasks.execute_distribution, "delay", lambda *_a, **kw: asked.append(kw)
    )

    def missing(resolution: str = "pending") -> DriftEvent:
        return DriftEvent(
            organization_id=page.org.id,
            site_id=page.site.id,
            device_id=page.gw.id,
            drift_type="resource_missing",
            resource_type="vlan",
            resource_id=page.vlan.id,
            severity="high",
            message="VLAN 40 is gone",
            resolution=resolution,
        )

    event = missing()
    db_session.add(event)
    await db_session.commit()
    answer = {"resolution": "ignore" if meanwhile == "ignored" else "reapply"}
    reply = await page.client.post(f"/drift/events/{event.id}/resolve", json=answer)
    assert reply.status_code == 200, reply.text
    if meanwhile != "ignored":
        assert [kw["drift_event_id"] for kw in asked] == [str(event.id)]
    if meanwhile.startswith("found again"):
        db_session.add(missing("accepted" if "accepted" in meanwhile else "pending"))
        await db_session.commit()

    @asynccontextmanager
    async def _session() -> Any:
        yield db_session

    monkeypatch.setattr(distribution_tasks, "AsyncSessionLocal", _session)
    await distribution_tasks._reopen_drift_event(str(event.id))

    rows = (await db_session.scalars(select(DriftEvent))).all()
    await db_session.refresh(event)
    if meanwhile == "nothing":
        assert (event.resolution, event.resolved_at, event.resolved_by) == ("pending", None, None)
    else:
        assert event.resolution != "pending" and event.resolved_at is not None
    still_open = sum(row.resolution == "pending" for row in rows)
    assert still_open == (meanwhile in ("nothing", "found again"))


@pytest.mark.parametrize(
    ("ended", "opened"),
    [
        ({"status": "completed"}, 0),
        ({"status": "already_ran", "phase": "finished", "all_applied": True}, 0),
        ({"status": "already_ran"}, 0),
        ({"status": "already_ran", "phase": "finished", "all_applied": False}, 1),
        ({"status": "already_ran", "phase": "applying", "all_applied": False}, 1),
        ({"status": "failed"}, 1),
        ({"status": "rolled_back"}, 1),
        ({"status": "error", "message": "No role map"}, 1),
        (RuntimeError("lost"), 1),
    ],
)
def test_the_run_opens_the_event_again_unless_it_ended_well(
    monkeypatch: pytest.MonkeyPatch, ended: Any, opened: int
) -> None:
    async def run(*_args: Any) -> dict[str, Any]:
        if isinstance(ended, Exception):
            raise ended
        return dict(ended)

    again: list[str] = []

    async def reopen(event_id: str) -> None:
        again.append(event_id)
        raise ConnectionError("and what goes wrong here is not the run's fault")

    monkeypatch.setattr(distribution_tasks, "_execute_distribution", run)
    monkeypatch.setattr(distribution_tasks, "_reopen_drift_event", reopen)
    for event_id in ("e1", None):
        out = distribution_tasks.execute_distribution.apply(
            args=("v", "s", "t"), kwargs={"drift_event_id": event_id}
        )
        assert out.successful() is not isinstance(ended, Exception)
    assert again == ["e1"] * opened


def test_an_empty_list_of_vlans_is_not_every_vlan() -> None:
    with pytest.raises(ValidationError):
        DistributeRequest(vlan_ids=[])
    assert DistributeRequest().vlan_ids is None
    assert DistributeRequest(vlan_ids=[40]).vlan_ids == [40]
