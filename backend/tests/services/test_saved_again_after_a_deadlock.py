# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A save that the database ended for another one is done once more, by the server itself.

Of two transactions that wait for each other PostgreSQL ends one. The agent was told to send
its scan again, but agents up to 1.0.4 and the desktop app never do, and nobody repeats a
DHCP sighting: everything the scan had found was lost.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import agents, discovery
from app.core.dependencies import CurrentUser
from app.models.agents import AgentSchedule, AgentScheduleRun, RemoteAgent
from app.models.core import Organization, Site, User
from app.models.devices import Device, DeviceStatus, DiscoveredHost
from app.services import remote_agent as ra

HERE, THERE = "192.0.2.10", "192.0.2.77"

# What the database says to the one of two transactions that it ends.
DEADLOCK = "DO $$ BEGIN RAISE EXCEPTION 'deadlock detected' USING ERRCODE = '40P01'; END $$"
NOT_IN_A_ROW = DEADLOCK.replace("40P01", "40001").replace("deadlock detected", "not serializable")
LOST = "SELECT 1/0"


class _Place:
    def __init__(self, session: AsyncSession, site: Site, agent: RemoteAgent, user: User) -> None:
        self.session, self.user = session, CurrentUser(user=user, permissions=["*"])
        self.site_id, self.organization_id = site.id, site.organization_id
        self.agent_id = agent.id

    def ends(self, monkeypatch: pytest.MonkeyPatch, times: int, statement: str = DEADLOCK) -> None:
        """The next ``times`` transactions end with their commit."""
        commit, left = self.session.commit, [statement] * times

        async def ended() -> None:
            if left:
                await self.session.flush()
                await self.session.execute(text(left.pop()))
            await commit()

        monkeypatch.setattr(self.session, "commit", ended)

    async def stored(self, model: type) -> list[str]:
        await self.session.rollback()  # Only what was committed is left
        query = select(model.ip_address).where(model.site_id == self.site_id, model.alive())
        return sorted(await self.session.scalars(query))


@pytest_asyncio.fixture
async def place(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> _Place:
    @contextlib.asynccontextmanager
    async def factory() -> AsyncIterator[AsyncSession]:
        try:
            yield db_session
        finally:
            await db_session.rollback()

    monkeypatch.setattr("app.db.async_session_factory", factory)
    monkeypatch.setattr("app.services.organization.OrganizationService._check_quota", AsyncMock())
    name = uuid4().hex[:8]
    org = Organization(name=f"again-{name}", slug=f"again-{name}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=f"lab-{name}")
    user = User(
        email=f"{name}@example.invalid",
        username=name,
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    agent = RemoteAgent(site_id=site.id, name="agent", agent_key=uuid4().hex)
    db_session.add(agent)
    await db_session.commit()
    return _Place(db_session, site, agent, user)


async def _reports(place: _Place, **more: Any) -> None:
    registry = ra.AgentRegistryService(None)  # type: ignore[arg-type]
    info = SimpleNamespace(site_id=place.site_id)
    registry._connections[str(place.agent_id)] = SimpleNamespace(info=info)
    report = ra.AgentReport(
        type=ra.AgentReportType.SCAN_RESULT,
        payload={"devices": [{"ip_address": HERE}, {"ip_address": THERE}], **more},
    )
    report.agent_id = str(place.agent_id)
    await registry._persist_scan_result(report)


async def _asks(place: _Place) -> None:
    payload = {"requested_ip": HERE, "mac_address": "02:00:00:00:00:C1"}
    await agents._store_dhcp_sighting(payload, place.site_id, place.organization_id, place.agent_id)


async def _pushes(place: _Place) -> None:
    hosts = [{"ip_address": HERE}, {"ip_address": THERE}]
    request = discovery.DiscoveryResultsRequest(site_id=place.site_id, results=hosts)
    answer = await discovery.push_discovery_results(request, place.session, place.user)
    assert (answer.created, answer.updated, answer.skipped) == (2, 0, 0)


async def _adopts(place: _Place) -> None:
    hosts = [{"ip_address": ip, "name": ip, "site_id": place.site_id} for ip in (HERE, THERE)]
    request = discovery.BulkAdoptRequest(devices=hosts)
    answer = await discovery.bulk_adopt_devices(request, place.user, place.session)
    assert (answer.total, answer.succeeded, answer.failed) == (2, 2, 0)
    assert [result["ip_address"] for result in answer.results] == [HERE, THERE]


SAVES = [
    pytest.param(_reports, DiscoveredHost, [HERE, THERE], id="a scan of an agent"),
    pytest.param(_asks, DiscoveredHost, [HERE], id="a DHCP request"),
    pytest.param(_pushes, DiscoveredHost, [HERE, THERE], id="a scan of the desktop app"),
    pytest.param(_adopts, Device, [HERE, THERE], id="an adoption of many"),
]
Save = Callable[[_Place], Awaitable[None]]


@pytest.mark.parametrize("ended", [DEADLOCK, NOT_IN_A_ROW], ids=["deadlock", "serialization"])
@pytest.mark.parametrize(("save", "model", "addresses"), SAVES)
async def test_the_server_saves_it_again_by_itself(
    place: _Place,
    monkeypatch: pytest.MonkeyPatch,
    save: Save,
    model: Any,
    addresses: list[str],
    ended: str,
) -> None:
    place.ends(monkeypatch, times=1, statement=ended)

    await save(place)

    assert await place.stored(model) == addresses


@pytest.mark.parametrize(("save", "model", "_addresses"), SAVES)
async def test_what_fails_twice_is_not_said_to_be_saved(
    place: _Place, monkeypatch: pytest.MonkeyPatch, save: Save, model: Any, _addresses: list[str]
) -> None:
    place.ends(monkeypatch, times=2)

    with pytest.raises(ra.ReportNotSaved if save is _reports else DBAPIError):
        await save(place)

    assert await place.stored(model) == []


@pytest.mark.parametrize(("save", "model", "_addresses"), SAVES[1:])
async def test_what_can_never_be_saved_is_not_tried_again(
    place: _Place, monkeypatch: pytest.MonkeyPatch, save: Save, model: Any, _addresses: list[str]
) -> None:
    place.ends(monkeypatch, times=1, statement=LOST)

    with pytest.raises(DBAPIError):
        await save(place)

    assert await place.stored(model) == []


def _is_lost_once(place: _Place, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The connection is lost while the database commits, which it does."""
    commit: Any = place.session.commit
    commits: list[str] = []

    async def lost() -> None:
        commits.append("commit")
        await commit()
        if len(commits) == 1:
            gone = ConnectionError("connection was closed in the middle of operation")
            raise DBAPIError("COMMIT", None, gone, connection_invalidated=True)

    monkeypatch.setattr(place.session, "commit", lost)
    return commits


@pytest.mark.parametrize(("save", "model", "addresses"), SAVES[:3])
async def test_hosts_are_saved_again_after_a_lost_connection(
    place: _Place, monkeypatch: pytest.MonkeyPatch, save: Save, model: Any, addresses: list[str]
) -> None:
    """Nobody knows whether they are stored, and to store them twice changes nothing."""
    commits = _is_lost_once(place, monkeypatch)

    if save is _pushes:
        hosts = [{"ip_address": HERE}, {"ip_address": THERE}]
        request = discovery.DiscoveryResultsRequest(site_id=place.site_id, results=hosts)
        await discovery.push_discovery_results(request, place.session, place.user)
    else:
        await save(place)

    assert len(commits) == 2
    assert await place.stored(model) == addresses


async def test_a_run_of_a_schedule_is_recorded_once(
    place: _Place, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An agent up to 1.0.4 gives a run no id: saved again, it was a second run."""
    notified = AsyncMock()
    monkeypatch.setattr(ra, "_maybe_notify_schedule_run", notified)
    schedule = AgentSchedule(
        organization_id=place.organization_id,
        site_id=place.site_id,
        name="nightly",
        cron="0 2 * * *",
    )
    place.session.add(schedule)
    await place.session.commit()
    schedule_id = schedule.id
    _is_lost_once(place, monkeypatch)

    await _reports(place, schedule_name="nightly", status="failed", error="cut short")

    # The try that found the run stored is the only one that can tell the user of it.
    (told,) = notified.await_args_list
    assert told.kwargs["schedule"].id == schedule_id
    assert (told.kwargs["new_host_count"], told.kwargs["total_device_count"]) == (2, 2)
    assert (told.kwargs["run_status"], told.kwargs["error_message"]) == ("failed", "cut short")
    runs = select(AgentScheduleRun.id).where(AgentScheduleRun.schedule_id == schedule_id)
    assert len(list(await place.session.scalars(runs))) == 1
    assert await place.stored(DiscoveredHost) == [HERE, THERE]
    await _reports(place, schedule_name="nightly")
    assert len(list(await place.session.scalars(runs))) == 2, "the next run is another one"
    assert notified.await_count == 2


async def test_a_run_that_the_agent_sends_again_is_told_once(
    place: _Place, monkeypatch: pytest.MonkeyPatch
) -> None:
    notified = AsyncMock()
    monkeypatch.setattr(ra, "_maybe_notify_schedule_run", notified)
    place.session.add(
        AgentSchedule(
            organization_id=place.organization_id,
            site_id=place.site_id,
            name="nightly",
            cron="0 2 * * *",
        )
    )
    await place.session.commit()
    run_id = str(uuid4())
    place.ends(monkeypatch, times=1)

    for _sent in range(2):
        await _reports(place, schedule_name="nightly", run_id=run_id)

    assert notified.await_count == 1


@pytest.mark.parametrize("saved", [True, False])
async def test_a_run_announces_what_the_lost_try_found(
    place: _Place, monkeypatch: pytest.MonkeyPatch, saved: bool
) -> None:
    """The agent's own path has a session per try. When the first one was saved, the second
    found the run recorded and stopped, and nothing announced the device; when it was not,
    the second finds the device itself."""
    await _adopts(place)
    here = update(Device).where(Device.site_id == place.site_id, Device.ip_address == HERE)
    await place.session.execute(here.values(status=DeviceStatus.OFFLINE))
    schedule = AgentSchedule(
        organization_id=place.organization_id,
        site_id=place.site_id,
        name="nightly",
        cron="0 2 * * *",
    )
    place.session.add(schedule)
    await place.session.commit()
    announced: list[str] = []

    async def announce(_event: Any, *, device_id: str, **_data: Any) -> None:
        announced.append(device_id)

    monkeypatch.setattr("app.services.discovered_hosts.publish_device_event", announce)
    monkeypatch.setattr(ra, "_maybe_notify_schedule_run", AsyncMock())

    @contextlib.asynccontextmanager
    async def of_its_own() -> AsyncIterator[AsyncSession]:
        place.session.info.clear()
        try:
            yield place.session
        finally:
            await place.session.rollback()

    monkeypatch.setattr("app.db.async_session_factory", of_its_own)
    if saved:
        _is_lost_once(place, monkeypatch)
    else:
        place.ends(monkeypatch, times=1)

    await _reports(place, schedule_name="nightly")

    assert len(announced) == 1


async def test_an_adoption_of_many_is_not_done_again_after_a_lost_connection(
    place: _Place, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Done again it said of every host that it is a device already."""
    commits = _is_lost_once(place, monkeypatch)

    with pytest.raises(DBAPIError):
        await _adopts(place)

    assert len(commits) == 1
    assert await place.stored(Device) == [HERE, THERE]


@pytest.mark.parametrize("first_try", ["ended", "ended, another one found it", "saved"])
async def test_a_device_that_is_back_is_announced_once(
    place: _Place, monkeypatch: pytest.MonkeyPatch, first_try: str
) -> None:
    """The scan is saved at the second try. When the save it had lost to found the device
    too, that one announced it. After a lost connection the first try may have been saved:
    the second one then finds the device online, and nothing announced it."""
    found_by_another = first_try == "ended, another one found it"
    await _adopts(place)
    here = update(Device).where(Device.site_id == place.site_id, Device.ip_address == HERE)
    await place.session.execute(here.values(status=DeviceStatus.OFFLINE))
    await place.session.commit()
    announced: list[str] = []

    async def announce(_event: Any, *, device_id: str, **_data: Any) -> None:
        announced.append(device_id)

    monkeypatch.setattr("app.services.discovered_hosts.publish_device_event", announce)
    rollback = place.session.rollback

    async def rolled_back() -> None:
        await rollback()
        if found_by_another:
            await place.session.execute(here.values(status=DeviceStatus.ONLINE))

    monkeypatch.setattr(place.session, "rollback", rolled_back)
    if first_try == "saved":
        _is_lost_once(place, monkeypatch)
    else:
        place.ends(monkeypatch, times=1)

    hosts = [{"ip_address": HERE}]
    request = discovery.DiscoveryResultsRequest(site_id=place.site_id, results=hosts)
    await discovery.push_discovery_results(request, place.session, place.user)

    assert len(announced) == (0 if found_by_another else 1)
