# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A map that cannot show every device keeps the network gear and says that it is cut (E893)."""

from __future__ import annotations

from uuid import uuid4

import pytest

from app.models.core import Organization, Site
from app.models.devices import Device
from app.schemas.topology import TopologyGraphResponse
from app.services.topology import TopologyService


async def test_the_switches_stay_and_the_reply_says_so(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = Organization(name="Map", slug=f"map-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    site = Site(name="HQ", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    kinds = ["voip_phone"] * 4 + ["camera", "switch", "access_point", "gateway"]
    db_session.add_all(
        [
            Device(
                id=uuid4(),
                site_id=site.id,
                name=f"{kind} {n}",
                device_type=kind,
                mac_address=f"02:00:00:{uuid4().hex[:2]}:{uuid4().hex[:2]}:0{n}",
            )
            for n, kind in enumerate(kinds)
        ]
    )
    await db_session.flush()
    service = TopologyService(db_session)

    async def shown() -> TopologyGraphResponse:
        graph = await service.get_topology_graph(org.id, include_health=False)
        return TopologyGraphResponse.model_validate(graph)

    whole = await shown()
    assert (len(whole.nodes), whole.truncated, whole.max_nodes) == (8, False, None)

    monkeypatch.setattr(TopologyService, "MAX_TOPOLOGY_NODES", 5)
    cut = await shown()
    assert (len(cut.nodes), cut.truncated, cut.max_nodes) == (5, True, 5)
    assert {"switch", "access_point", "gateway"} <= {n.device_type for n in cut.nodes}
    assert {n.id for n in (await shown()).nodes} == {n.id for n in cut.nodes}

    # Exactly as many as fit is not cut.
    monkeypatch.setattr(TopologyService, "MAX_TOPOLOGY_NODES", 8)
    assert (await shown()).truncated is False
