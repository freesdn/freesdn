# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Tests for build_discovery_topology — graph assembly from discovered_hosts.

The chapter's invariants:
- Hosts get a `subnet_id` when their IP matches a Site.subnets CIDR
- Subnet nodes are produced and host_count is correct
- Virtual host→subnet edges are emitted
- Real LLDP edges from topology_edges surface in the response
- include_adopted=False filters adopted rows out
- Empty inputs return empty graph (not 500)
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.discovery import build_discovery_topology


@pytest_asyncio.fixture
async def org_and_site(db_session: AsyncSession):
    """Create an org and a site claiming 192.168.1.0/24."""
    from app.models.core import Organization, Site

    org = Organization(
        name=f"topo-org-{uuid4()}",
        slug=f"topo-org-{uuid4().hex[:8]}",
    )
    db_session.add(org)
    await db_session.flush()

    site = Site(
        organization_id=org.id,
        name="Test Lab",
        slug=f"demo-lab-{uuid4().hex[:6]}",
        subnets=[{"cidr": "192.168.1.0/24", "name": "Test Lab LAN", "vlan_id": 1}],
    )
    db_session.add(site)
    await db_session.flush()
    return org.id, site.id


async def _add_host(
    session: AsyncSession,
    *,
    site_id: UUID,
    organization_id: UUID,
    ip: str,
    mac: str | None = None,
    hostname: str | None = None,
    is_adopted: bool = False,
) -> UUID:
    from app.models.devices import DiscoveredHost

    now = datetime.now(UTC)
    row = DiscoveredHost(
        site_id=site_id,
        organization_id=organization_id,
        ip_address=ip,
        mac_address=mac,
        hostname=hostname,
        discovered_via=["ping"],
        is_adopted=is_adopted,
        first_seen=now,
        last_seen=now,
    )
    session.add(row)
    await session.flush()
    return row.id


async def _add_edge(
    session: AsyncSession,
    *,
    site_id: UUID,
    organization_id: UUID,
    local_interface: str,
    chassis: str,
    port: str,
    system_name: str | None = None,
    protocol: str = "lldp",
    address: str | None = None,
) -> UUID:
    from app.models.devices import TopologyEdge

    now = datetime.now(UTC)
    row = TopologyEdge(
        site_id=site_id,
        organization_id=organization_id,
        protocol=protocol,
        neighbor_mgmt_address=address,
        local_interface=local_interface,
        neighbor_chassis_id=chassis,
        neighbor_port_id=port,
        neighbor_system_name=system_name,
        first_seen=now,
        last_seen=now,
    )
    session.add(row)
    await session.flush()
    return row.id


class TestBuildDiscoveryTopology:
    @pytest.mark.asyncio
    async def test_empty_when_no_data(
        self, db_session: AsyncSession, org_and_site
    ) -> None:
        org_id, site_id = org_and_site
        result = await build_discovery_topology(
            db_session,
            organization_id=org_id,
            site_id=site_id,
        )
        assert result == {"nodes": [], "edges": [], "subnets": []}

    @pytest.mark.asyncio
    async def test_subnet_grouping_and_virtual_edges(
        self, db_session: AsyncSession, org_and_site
    ) -> None:
        org_id, site_id = org_and_site

        # Two hosts in subnet, one outside
        await _add_host(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            ip="192.168.1.150",
            mac="aa:bb:cc:00:00:01",
        )
        await _add_host(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            ip="192.168.1.51",
            mac="aa:bb:cc:00:00:02",
        )
        await _add_host(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            ip="10.0.5.5",
            mac="aa:bb:cc:00:00:03",
        )
        await db_session.flush()

        result = await build_discovery_topology(
            db_session, organization_id=org_id, site_id=site_id
        )

        host_nodes = [n for n in result["nodes"] if n["type"] == "host"]
        subnet_nodes = [n for n in result["nodes"] if n["type"] == "subnet"]

        assert len(host_nodes) == 3
        assert len(subnet_nodes) == 1
        assert subnet_nodes[0]["cidr"] == "192.168.1.0/24"
        assert subnet_nodes[0]["host_count"] == 2

        # 2 in-subnet hosts get subnet_id; 1 outside doesn't
        with_subnet = [n for n in host_nodes if n["subnet_id"]]
        without_subnet = [n for n in host_nodes if not n["subnet_id"]]
        assert len(with_subnet) == 2
        assert len(without_subnet) == 1
        assert without_subnet[0]["ip_address"] == "10.0.5.5"

        # Virtual subnet_member edges: one per in-subnet host
        virt_edges = [e for e in result["edges"] if e["type"] == "subnet_member"]
        assert len(virt_edges) == 2

    @pytest.mark.asyncio
    async def test_lldp_edge_surfaces(
        self, db_session: AsyncSession, org_and_site
    ) -> None:
        org_id, site_id = org_and_site

        await _add_edge(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            local_interface="eth0",
            chassis="aa:bb:cc:dd:ee:ff",
            port="Gi1/0/1",
            system_name="lab-switch",
        )
        await db_session.flush()

        result = await build_discovery_topology(
            db_session, organization_id=org_id, site_id=site_id
        )

        lldp_edges = [e for e in result["edges"] if e["type"] == "lldp"]
        assert len(lldp_edges) == 1
        assert lldp_edges[0]["neighbor_system_name"] == "lab-switch"
        assert lldp_edges[0]["source"] == "agent-iface:eth0"
        assert lldp_edges[0]["target"] == "aa:bb:cc:dd:ee:ff"

    @pytest.mark.asyncio
    async def test_include_adopted_filter(
        self, db_session: AsyncSession, org_and_site
    ) -> None:
        org_id, site_id = org_and_site

        await _add_host(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            ip="192.168.1.150",
            is_adopted=False,
        )
        await _add_host(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            ip="192.168.1.51",
            is_adopted=True,
        )
        await db_session.flush()

        with_adopted = await build_discovery_topology(
            db_session,
            organization_id=org_id,
            site_id=site_id,
            include_adopted=True,
        )
        without_adopted = await build_discovery_topology(
            db_session,
            organization_id=org_id,
            site_id=site_id,
            include_adopted=False,
        )

        assert len([n for n in with_adopted["nodes"] if n["type"] == "host"]) == 2
        assert (
            len([n for n in without_adopted["nodes"] if n["type"] == "host"]) == 1
        )

    @pytest.mark.asyncio
    async def test_org_isolation_unless_superuser(
        self, db_session: AsyncSession, org_and_site
    ) -> None:
        """Foreign org's discovered hosts must not appear unless superuser."""
        from app.models.core import Organization, Site

        org_id, site_id = org_and_site

        # Make a foreign org with its own host
        other_org = Organization(
            name=f"other-{uuid4()}",
            slug=f"other-{uuid4().hex[:8]}",
        )
        db_session.add(other_org)
        await db_session.flush()
        other_site = Site(
            organization_id=other_org.id,
            name="Other",
            slug=f"other-{uuid4().hex[:6]}",
            subnets=[{"cidr": "10.10.10.0/24"}],
        )
        db_session.add(other_site)
        await db_session.flush()
        await _add_host(
            db_session,
            site_id=other_site.id,
            organization_id=other_org.id,
            ip="10.10.10.10",
        )
        await db_session.flush()

        # Non-superuser at org_and_site's org: should NOT see other org's host
        result = await build_discovery_topology(
            db_session,
            organization_id=org_id,
            site_id=None,  # no site filter — exercise org gate
            is_superuser=False,
        )
        host_ips = {n["ip_address"] for n in result["nodes"] if n["type"] == "host"}
        assert "10.10.10.10" not in host_ips

        # Superuser without site filter sees both orgs
        result_super = await build_discovery_topology(
            db_session,
            organization_id=None,
            site_id=None,
            is_superuser=True,
        )
        super_ips = {
            n["ip_address"] for n in result_super["nodes"] if n["type"] == "host"
        }
        assert "10.10.10.10" in super_ips


async def test_the_links_of_two_agents_are_told_apart(
    db_session: AsyncSession, org_and_site
) -> None:
    """E858: a link names its agent's port only ("agent-iface:eth0"), so the map drew the
    neighbours of two agents on one node. The ids stay as the page knows them."""
    from app.models.agents import RemoteAgent
    from app.models.devices import TopologyEdge

    org_id, site_id = org_and_site
    agents = [
        RemoteAgent(
            site_id=site_id,
            organization_id=org_id,
            name=name,
            agent_key=f"key-{uuid4().hex}",
            status="online",
        )
        for name in ("north", "south")
    ]
    db_session.add_all(agents)
    await db_session.flush()
    for n, agent in enumerate([*agents, None]):
        edge_id = await _add_edge(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            local_interface="eth0",
            chassis=f"aa:bb:cc:dd:ee:0{n}",
            port="Gi1/0/1",
        )
        edge = await db_session.get(TopologyEdge, edge_id)
        edge.discovered_by_agent_id = agent.id if agent else None
    await db_session.flush()

    result = await build_discovery_topology(db_session, organization_id=org_id, site_id=site_id)

    links = {e["target"]: e for e in result["edges"]}
    assert {target: e["agent_id"] for target, e in links.items()} == {
        "aa:bb:cc:dd:ee:00": str(agents[0].id),
        "aa:bb:cc:dd:ee:01": str(agents[1].id),
        "aa:bb:cc:dd:ee:02": None,
    }
    assert {e["source"] for e in links.values()} == {"agent-iface:eth0"}


async def test_a_scanned_link_an_agent_heard_before_stays_for_a_day(
    db_session: AsyncSession, org_and_site
) -> None:
    """E1107: a scan in the agent's window found the link again and left it with the id of
    the agent that heard it last week: it went from the map an hour later, not a day."""
    from app.api.v1.endpoints import discovery
    from app.core.dependencies import CurrentUser
    from app.models.agents import RemoteAgent
    from app.models.core import User
    from app.models.devices import TopologyEdge

    org_id, site_id = org_and_site
    agent = RemoteAgent(
        site_id=site_id,
        organization_id=org_id,
        name="north",
        agent_key=f"key-{uuid4().hex}",
        status="offline",
    )
    db_session.add(agent)
    await db_session.flush()
    edge_id = await _add_edge(
        db_session,
        site_id=site_id,
        organization_id=org_id,
        local_interface="eth0",
        chassis="AA:BB:CC:DD:EE:07",
        port="Gi1/0/7",
    )
    edge = await db_session.get(TopologyEdge, edge_id)
    edge.discovered_by_agent_id = agent.id
    edge.last_seen = datetime.now(UTC) - timedelta(days=7)
    await db_session.flush()

    found = {
        "local_interface": "eth0",
        "neighbor_chassis_id": "AA:BB:CC:DD:EE:07",
        "neighbor_port_id": "Gi1/0/7",
    }
    answer = await discovery.push_topology_edges(
        discovery._TopologyEdgesRequest(site_id=site_id, edges=[found]),
        session=db_session,
        current_user=CurrentUser(
            user=User(id=uuid4(), organization_id=org_id, role="org_admin", email="a@example.test"),
            permissions=["*"],
        ),
    )
    assert (answer["created"], answer["updated"]) == (0, 1)
    await db_session.refresh(edge)
    assert edge.last_seen > datetime.now(UTC) - timedelta(minutes=5)
    edge.last_seen = datetime.now(UTC) - timedelta(hours=2)  # two hours later
    await db_session.flush()

    result = await build_discovery_topology(db_session, organization_id=org_id, site_id=site_id)

    assert [e["target"] for e in result["edges"]] == ["AA:BB:CC:DD:EE:07"]


async def test_a_link_nobody_hears_any_more_leaves_the_map(
    db_session: AsyncSession, org_and_site
) -> None:
    """E1107: the link of a cable that was moved stayed on the map for good, beside the new
    one. A running agent hears a neighbour every minute, a scan in its window only once."""
    from app.models.agents import RemoteAgent
    from app.models.devices import TopologyEdge

    org_id, site_id = org_and_site
    agent = RemoteAgent(
        site_id=site_id,
        organization_id=org_id,
        name="north",
        agent_key=f"key-{uuid4().hex}",
        status="online",
    )
    db_session.add(agent)
    await db_session.flush()
    seen = {}
    for name, heard_by, ago in (
        ("heard now", agent, timedelta(minutes=2)),
        ("agent restarted", agent, timedelta(minutes=50)),
        ("cable moved", agent, timedelta(minutes=70)),
        ("scanned last night", None, timedelta(hours=20)),
        ("scanned last week", None, timedelta(days=7)),
    ):
        edge_id = await _add_edge(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            local_interface="eth0",
            chassis=name,
            port="Gi1/0/1",
        )
        edge = await db_session.get(TopologyEdge, edge_id)
        edge.discovered_by_agent_id = heard_by.id if heard_by else None
        edge.last_seen = seen[name] = datetime.now(UTC) - ago
    await db_session.flush()

    result = await build_discovery_topology(db_session, organization_id=org_id, site_id=site_id)

    on_the_map = {e["target"]: e for e in result["edges"]}
    assert set(on_the_map) == {"heard now", "agent restarted", "scanned last night"}
    for name, edge in on_the_map.items():
        assert edge["last_seen"] == seen[name].isoformat()


async def test_a_switch_that_speaks_both_protocols_is_one_link(
    db_session: AsyncSession, org_and_site
) -> None:
    """E1200: LLDP names it by its hardware address and CDP by its host name, so the map had
    it twice."""
    org_id, site_id = org_and_site

    async def _heard(protocol: str, chassis: str, port: str, interface: str = "eth0", **who):
        await _add_edge(
            db_session,
            site_id=site_id,
            organization_id=org_id,
            local_interface=interface,
            chassis=chassis,
            port=port,
            protocol=protocol,
            **who,
        )

    await _heard("lldp", "aa:bb:cc:dd:ee:01", "Gi0/1", system_name="Core-1.example.net")
    await _heard("cdp", "core-1", "GigabitEthernet0/1", system_name="core-1")
    await _heard("lldp", "aa:bb:cc:dd:ee:02", "7", interface="eth1", address="192.0.2.7")
    await _heard("cdp", "rack(FOC1)", "Port 7", interface="eth1", address="192.0.2.7")
    # Others: behind another interface, and one that LLDP does not tell.
    await _heard("cdp", "core-1", "GigabitEthernet0/2", interface="eth2", system_name="core-1")
    await _heard("cdp", "phone-9", "Port 1", system_name="phone-9")

    graph = await build_discovery_topology(db_session, organization_id=org_id, site_id=site_id)

    links = [(e["source"].removeprefix("agent-iface:"), e["target"]) for e in graph["edges"]]
    assert sorted(links) == [
        ("eth0", "aa:bb:cc:dd:ee:01"),
        ("eth0", "phone-9"),
        ("eth1", "aa:bb:cc:dd:ee:02"),
        ("eth2", "core-1"),
    ]
