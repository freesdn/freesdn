# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One device's raw answer does not cost a scan its other hosts.

A banner is what the device sent: Dropbear's key exchange follows its version line in the
same packet, Telnet negotiates with zero bytes. PostgreSQL stores no NUL in text or JSONB.
The write of that host failed, the transaction was over, every later host and the commit
failed too, and the report counted as handled: the agent never sent it again.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import discovery
from app.core.dependencies import CurrentUser
from app.models.agents import AgentSchedule, AgentScheduleRun, AgentTask, RemoteAgent
from app.models.core import Organization, Site, User, UserRole
from app.models.devices import Device, DiscoveredHost, TopologyEdge
from app.services import discovered_hosts as dh
from app.services import remote_agent as ra
from app.services.remote_agent import AgentReport, AgentReportType

DROPBEAR = "SSH-2.0-dropbear_2020.81\r\n\x00\x00\x01\x04\n\x14curve25519-sha256"
GOOD = {"ip_address": "192.0.2.20", "mac_address": "02:00:00:00:00:20", "hostname": "good"}


@pytest_asyncio.fixture
async def site(db_session: AsyncSession) -> Site:
    org = Organization(name=f"raw-{uuid4()}", slug=f"raw-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=f"lab-{uuid4().hex[:6]}")
    db_session.add(site)
    await db_session.commit()
    return site


async def _save(session: AsyncSession, site: Site, *hosts: dict[str, Any]) -> dict[str, Any]:
    """One scan's hosts, committed as every caller does."""
    summary = await dh.upsert_batch(
        session,
        site_id=site.id,
        organization_id=site.organization_id,
        discovered_by_agent_id=None,
        hosts=list(hosts),
    )
    await session.commit()
    return summary


async def _hosts(session: AsyncSession, site: Site) -> dict[str, DiscoveredHost]:
    rows = await session.execute(select(DiscoveredHost).where(DiscoveredHost.site_id == site.id))
    return {row.ip_address: row for row in rows.scalars()}


@pytest.mark.parametrize(
    "raw",
    [
        {"services": {"ssh": DROPBEAR}},
        {"services": {"tel\x00net": {"banner": ["\x01\x03login\x00"]}}},
        {"mdns_services": ["_http\x00._tcp"]},
        {"ssdp_info": {"server": "\x00UPnP"}},
        {"hostname": "cam\x00\x00"},
        {"extra": {"title": "Log\x00in", "server_header": "App\x00"}},
        {"lldp_system_name": "sw\x001", "lldp_capabilities": ["bri\x00dge"]},
        {"discovered_by": "ban\x00ner"},
        {"services": {"load": float("nan")}},
        {"hostname": "cam\ud800"},
    ],
)
async def test_what_the_database_cannot_hold_is_left_out(
    db_session: AsyncSession, site: Site, raw: dict[str, Any]
) -> None:
    summary = await _save(db_session, site, {"ip_address": "192.0.2.10", **raw}, GOOD)

    assert (summary["created"], summary["skipped"]) == (2, 0)
    assert set(await _hosts(db_session, site)) == {"192.0.2.10", "192.0.2.20"}


async def test_the_readable_part_of_a_banner_is_kept(db_session: AsyncSession, site: Site) -> None:
    await _save(
        db_session,
        site,
        {
            "ip_address": "192.0.2.10",
            "services": {"ssh": DROPBEAR, "ftp": "220-Hello\r\n220 Ready\tnow"},
        },
    )

    row = (await _hosts(db_session, site))["192.0.2.10"]
    assert row.services == {
        "ssh": "SSH-2.0-dropbear_2020.81\r\n\ncurve25519-sha256",
        "ftp": "220-Hello\r\n220 Ready\tnow",
    }


@pytest.mark.parametrize(
    "bad",
    [
        {"ip_address": "192.0.2.10", "mac_address": "02:00:00:00:00:10:AA:BB"},  # Too long
        {"ip_address": "192.0.2.10", "manufacturer_confidence": "high"},  # Not a number
        {"ip_address": ["192.0.2.10"]},
        ["192.0.2.10"],
    ],
)
async def test_a_host_that_cannot_be_stored_costs_only_itself(
    db_session: AsyncSession, site: Site, bad: Any
) -> None:
    before = {"ip_address": "192.0.2.5"}
    summary = await _save(db_session, site, before, bad, GOOD)

    assert (summary["created"], summary["skipped"]) == (2, 1)
    assert set(await _hosts(db_session, site)) == {"192.0.2.5", "192.0.2.20"}


@pytest.mark.parametrize("step", ["upsert_discovered_host", "_maybe_auto_adopt_for_site"])
@pytest.mark.parametrize(
    "statement",
    [
        "SELECT pg_terminate_backend(pg_backend_pid())",
        # What the database says to the one of two transactions that it ends.
        "DO $$ BEGIN RAISE EXCEPTION 'deadlock detected' USING ERRCODE = '40P01'; END $$",
    ],
)
async def test_a_lost_database_is_no_host_s_fault(monkeypatch, step: str, statement: str) -> None:
    """Counted as skipped hosts, the report was handled; the agent keeps it when told."""
    from app.db.session import create_test_engine

    async def the_server_ends(session: AsyncSession, **_host: Any) -> None:
        await session.execute(text(statement))

    stored = SimpleNamespace(id=uuid4(), first_seen=None)
    monkeypatch.setattr(dh, "upsert_discovered_host", AsyncMock(return_value=stored))
    monkeypatch.setattr(dh, step, the_server_ends)
    engine = create_test_engine()
    try:
        session = AsyncSession(engine)
        with pytest.raises(DBAPIError) as lost:
            await dh.upsert_batch(
                session,
                site_id=uuid4(),
                organization_id=uuid4(),
                discovered_by_agent_id=None,
                hosts=[GOOD],
            )
        assert ra._save_may_succeed_later(lost.value)
        await session.close()
    finally:
        await engine.dispose()


# ── The hosts a site adopts by itself ───────────────────────────


async def test_an_automatic_adoption_takes_the_cleaned_host(
    db_session: AsyncSession, site: Site
) -> None:
    site.settings = {"auto_adopt_known_vendors": True}
    await db_session.commit()
    known = {"recommended_driver": "hikvision", "vendor_confidence": 95, "vendor": "Hikvision"}

    summary = await _save(db_session, site, {**GOOD, **known, "hostname": "cam\x00-1"})

    assert summary["auto_adopted"] == 1
    device = (
        await db_session.execute(select(Device).where(Device.site_id == site.id))
    ).scalar_one()
    assert device.name == "cam-1"


async def test_a_failed_automatic_adoption_does_not_cost_the_scan(
    db_session: AsyncSession, site: Site, monkeypatch
) -> None:
    async def fails(session: AsyncSession, **_kw: Any) -> int:
        await session.execute(text("SELECT 1/0"))
        return 1

    monkeypatch.setattr(dh, "_maybe_auto_adopt_for_site", fails)
    await _save(db_session, site, GOOD)

    assert set(await _hosts(db_session, site)) == {"192.0.2.20"}


# ── The report as the agent sends it ────────────────────────────


@pytest_asyncio.fixture
async def agent(db_session: AsyncSession, site: Site, monkeypatch) -> RemoteAgent:
    row = RemoteAgent(
        agent_key=uuid4().hex, name="edge", organization_id=site.organization_id, site_id=site.id
    )
    db_session.add(row)
    await db_session.commit()

    class _Session:
        async def __aenter__(self) -> AsyncSession:
            return db_session

        async def __aexit__(self, *exc: Any) -> bool:
            if exc[0] is not None:
                await db_session.rollback()
            return False

    monkeypatch.setattr("app.db.async_session_factory", _Session)
    return row


async def _report(agent: RemoteAgent, kind: AgentReportType, payload: dict, command: UUID) -> None:
    """As the connection hands it on: the persister, then the interactive task."""
    registry = ra.AgentRegistryService.__new__(ra.AgentRegistryService)
    registry._connections = {
        str(agent.id): SimpleNamespace(info=SimpleNamespace(site_id=agent.site_id))
    }
    registry._interactive_tasks = {str(command)}
    report = AgentReport(type=kind, payload=payload, command_id=str(command))
    report.agent_id = str(agent.id)
    if kind == AgentReportType.SCAN_RESULT:
        await registry._persist_scan_result(report)
    await registry._update_interactive_task(report)


async def _task(session: AsyncSession, agent: RemoteAgent) -> AgentTask:
    task = AgentTask(agent_id=agent.id, task_type="scan_network", task_data={}, status="running")
    session.add(task)
    await session.commit()
    return task


async def test_an_interactive_scan_of_an_older_agent_is_recorded(
    db_session: AsyncSession, site: Site, agent: RemoteAgent
) -> None:
    """Agent 1.0.4 sends the banners under ``extra``; the task keeps the hosts as sent."""
    task = await _task(db_session, agent)
    raw = {"ip_address": "192.0.2.10", "extra": {"banners": [{"banner": DROPBEAR}]}}

    await _report(agent, AgentReportType.SCAN_RESULT, {"devices": [raw, GOOD], "total": 2}, task.id)

    await db_session.refresh(task)
    assert task.status == "completed"
    assert [d["ip_address"] for d in (task.result or {})["devices"]] == ["192.0.2.10", "192.0.2.20"]
    assert set(await _hosts(db_session, site)) == {"192.0.2.10", "192.0.2.20"}


@pytest.mark.parametrize(
    ("kind", "payload", "status"),
    [
        (AgentReportType.ERROR, {"message": "device said \x00"}, "failed"),
        (AgentReportType.ACTION_RESULT, {"result": {"body": "a\x00b"}}, "completed"),
    ],
)
async def test_a_task_ends_whatever_the_device_answered(
    db_session: AsyncSession, agent: RemoteAgent, kind, payload: dict, status: str
) -> None:
    task = await _task(db_session, agent)
    await _report(agent, kind, payload, task.id)

    await db_session.refresh(task)
    assert task.status == status


async def test_a_scheduled_scan_s_error_text_does_not_cost_its_hosts(
    db_session: AsyncSession, site: Site, agent: RemoteAgent
) -> None:
    schedule = AgentSchedule(
        organization_id=site.organization_id, site_id=site.id, name="nightly", cron="0 2 * * *"
    )
    db_session.add(schedule)
    await db_session.commit()
    payload = {
        "devices": [GOOD],
        "schedule_name": "nightly",
        "status": "failed",
        "error": "BannerScanner failed: \x00\x01",
    }

    await _report(agent, AgentReportType.SCAN_RESULT, payload, uuid4())

    assert set(await _hosts(db_session, site)) == {"192.0.2.20"}
    run = (
        await db_session.execute(
            select(AgentScheduleRun).where(AgentScheduleRun.schedule_id == schedule.id)
        )
    ).scalar_one()
    assert run.status == "failed"
    assert run.error_message.startswith("BannerScanner failed:. The devices this run did not")


# ── What is no scan ─────────────────────────────────────────────


async def test_a_heartbeat_with_a_zero_byte_is_a_sign_of_life(
    db_session: AsyncSession, agent: RemoteAgent, monkeypatch
) -> None:
    """The row was not written at all, and a live agent counted as offline."""
    sample = AsyncMock()
    monkeypatch.setattr(ra.AgentConnection, "_record_heartbeat_sample", sample)
    info = ra.AgentInfo(agent_id=str(agent.id), site_id=agent.site_id, site_name="Lab")
    payload = {
        "version": "1.0.5\x00",
        "platform": "Linux\x00",
        "hostname": "edge\x00-1",
        "uptime_seconds": 7,
        "capabilities": {"scan_types": ["quick\x00"], "interfaces": [{"name": "eth\x000"}]},
    }

    await ra.AgentConnection(info, websocket=None)._handle_report(
        AgentReport(type=AgentReportType.HEARTBEAT, payload=payload)
    )

    await db_session.refresh(agent)
    assert agent.last_heartbeat is not None
    assert (agent.version, agent.platform, agent.last_hostname) == ("1.0.5", "Linux", "edge-1")
    assert agent.capabilities == {"scan_types": ["quick"], "interfaces": [{"name": "eth0"}]}
    assert "\x00" not in str(sample.await_args)


async def test_a_neighbour_with_a_zero_byte_in_its_name_is_stored(
    db_session: AsyncSession, site: Site, agent: RemoteAgent, caplog: pytest.LogCaptureFixture
) -> None:
    registry = ra.AgentRegistryService.__new__(ra.AgentRegistryService)
    registry._connections = {
        str(agent.id): SimpleNamespace(info=SimpleNamespace(site_id=agent.site_id))
    }
    neighbor = {
        "chassis_id": "02:00:00:00:00:01\x00",
        "port_id": "Gi0/1\nERROR forged",
        "system_name": "core\x00",
        "capabilities": ["bridge\x00"],
    }
    report = AgentReport(
        type=AgentReportType.TOPOLOGY_UPDATE,
        payload={"local_interface": "eth0", "neighbor": neighbor},
    )
    report.agent_id = str(agent.id)
    caplog.set_level("INFO", logger=ra.logger.name)

    await registry._persist_topology_update(report)

    (edge,) = (
        await db_session.scalars(select(TopologyEdge).where(TopologyEdge.site_id == site.id))
    ).all()
    assert (edge.neighbor_chassis_id, edge.neighbor_system_name, edge.neighbor_capabilities) == (
        "02:00:00:00:00:01",
        "core",
        ["bridge"],
    )
    (said,) = [r.getMessage() for r in caplog.records if r.name == ra.logger.name]
    assert "forged" in said and "\n" not in said


async def test_the_desktop_agent_s_neighbours_are_cleaned_too(
    db_session: AsyncSession, site: Site
) -> None:
    """One such name cost the whole batch; one that is nothing else names no neighbour."""
    account = User(
        id=uuid4(),
        email="admin@example.com",
        organization_id=site.organization_id,
        role=UserRole.ORG_ADMIN,
        is_active=True,
    )
    edge = {"local_interface": "eth0", "neighbor_port_id": "1", "neighbor_chassis_id": "sw-1"}
    request = discovery._TopologyEdgesRequest(
        site_id=site.id,
        edges=[
            {**edge, "neighbor_system_name": "core\x00"},
            {**edge, "neighbor_chassis_id": "\x00\x01"},
        ],
    )

    answer = await discovery.push_topology_edges(
        request, db_session, CurrentUser(account, ["discovery:write"])
    )

    assert (answer["created"], answer["updated"]) == (1, 0)
    (stored,) = (
        await db_session.scalars(select(TopologyEdge).where(TopologyEdge.site_id == site.id))
    ).all()
    assert (stored.neighbor_chassis_id, stored.neighbor_system_name) == ("sw-1", "core")


# ── What an agent says of its own update ────────────────────────


@pytest.mark.parametrize(("success", "level"), [(False, "WARNING"), (True, "INFO")])
async def test_an_update_the_agent_did_not_take_is_in_the_log(
    caplog: pytest.LogCaptureFixture, success: bool, level: str
) -> None:
    """The report answers no command, and the server dropped it without a word."""
    registry = ra.AgentRegistryService.__new__(ra.AgentRegistryService)
    payload = {
        "action": "auto_update",
        "version": "1.0.5",
        "success": success,
        "detail": "refused_after_rollback\nWARNING forged" + "x" * 9000,
    }
    report = AgentReport(type=AgentReportType.ACTION_RESULT, payload=payload)
    report.agent_id = "agent-7"
    caplog.set_level("INFO", logger=ra.logger.name)

    await registry._update_interactive_task(report)

    (record,) = caplog.records
    said = record.getMessage()
    assert record.levelname == level
    assert all(word in said for word in ("agent-7", "1.0.5", "refused_after_rollback"))
    assert "\n" not in said and len(said) < 400
