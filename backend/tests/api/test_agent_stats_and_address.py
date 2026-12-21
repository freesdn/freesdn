"""
Agent stats breakdowns and the agent's last address.

Found in the desktop agent walk (2026-12-10): ``GET /agents/stats`` declared
``by_type`` and ``by_platform`` and always answered ``{}`` for both, and every
agent's ``last_ip`` stayed empty because nothing wrote it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

from app.api.v1.endpoints.agents import _connection_values
from app.models.agents import RemoteAgent
from app.models.core import Organization, Site
from app.services.remote_agent import PersistentAgentService


async def _fleet(db_session):
    org = Organization(id=uuid4(), name="Agent stats", slug="agent-stats-" + uuid4().hex[:8])
    db_session.add(org)
    await db_session.flush()
    sites = [
        Site(id=uuid4(), organization_id=org.id, name=f"S{i}", slug=f"s{i}-" + uuid4().hex[:8])
        for i in range(2)
    ]
    db_session.add_all(sites)
    await db_session.flush()

    def agent(site, agent_type, platform, **kw):
        return RemoteAgent(
            id=uuid4(),
            organization_id=org.id,
            site_id=site.id,
            name=f"a-{uuid4().hex[:6]}",
            agent_type=agent_type,
            platform=platform,
            agent_key="hash-" + uuid4().hex,
            **kw,
        )

    db_session.add_all(
        [
            agent(sites[0], "site", "linux"),
            agent(sites[0], "site", "windows"),
            agent(sites[1], "scanner", "linux"),
            agent(sites[1], "collector", None),
            agent(sites[0], "site", "linux", deleted_at=datetime.now(UTC)),
        ]
    )
    await db_session.flush()
    return org, sites


async def test_the_stats_say_what_kinds_of_agents_there_are(db_session):
    org, _sites = await _fleet(db_session)

    stats = await PersistentAgentService(db_session).get_agent_stats(organization_id=org.id)

    assert stats["total"] == 4
    assert stats["by_type"] == {"site": 2, "scanner": 1, "collector": 1}
    assert stats["by_platform"] == {"linux": 2, "windows": 1, "unknown": 1}


async def test_a_site_scope_narrows_the_breakdowns_too(db_session):
    org, sites = await _fleet(db_session)

    stats = await PersistentAgentService(db_session).get_agent_stats(
        organization_id=org.id, scope=RemoteAgent.site_id == sites[1].id
    )

    assert stats["total"] == 2
    assert stats["by_type"] == {"scanner": 1, "collector": 1}
    assert stats["by_platform"] == {"linux": 1, "unknown": 1}


def test_a_handshake_records_where_the_agent_connected_from():
    agent = SimpleNamespace(total_connections=3)

    values = _connection_values(agent, SimpleNamespace(client=SimpleNamespace(host="10.250.9.10")))

    assert values["last_ip"] == "10.250.9.10"
    assert values["status"] == "online"
    assert values["total_connections"] == 4


def test_a_handshake_without_a_peer_address_leaves_the_last_one():
    values = _connection_values(
        SimpleNamespace(total_connections=None), SimpleNamespace(client=None)
    )

    assert "last_ip" not in values
    assert values["total_connections"] == 1
