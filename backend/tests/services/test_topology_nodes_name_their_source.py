# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A device on the map says who made it, and which controller knows it by which id (E1532):
only of the devices the reader may see anyway."""

from __future__ import annotations

from uuid import uuid4

from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.schemas.topology import TopologyGraphResponse
from app.services.topology import TopologyService


async def test_a_node_names_its_maker_and_its_controller(db_session) -> None:
    org = Organization(name="Map", slug=f"map-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    here, there = (Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("a", "b"))
    db_session.add_all([here, there])
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=there.id, controller_type="omada", host="192.0.2.30", port=443
    )
    db_session.add(ctrl)
    await db_session.flush()
    known, alone, hidden = (
        Device(name=name, site_id=site.id, device_type="switch", mac_address=mac, **more)
        for name, site, mac, more in (
            (
                "known",
                here,
                "02:00:5E:00:32:01",
                {"manufacturer": "TP-Link", "controller_id": ctrl.id, "external_id": "dev-1"},
            ),
            ("alone", here, "02:00:5E:00:32:02", {}),
            ("hidden", there, "02:00:5E:00:32:03", {"external_id": "dev-3"}),
        )
    )
    db_session.add_all([known, alone, hidden])
    await db_session.flush()

    async def _shown(sites: set | None) -> dict[str, tuple]:
        graph = await TopologyService(db_session).get_topology_graph(
            org.id, include_health=False, accessible_site_ids=sites
        )
        nodes = TopologyGraphResponse.model_validate(graph).model_dump()["nodes"]
        names = ("manufacturer", "controller_id", "external_id")
        return {node["label"]: tuple(node[name] for name in names) for node in nodes}

    limited = await _shown({here.id})
    assert limited == {
        "known": ("TP-Link", ctrl.id, "dev-1"),
        "alone": (None, None, None),
    }
    assert await _shown(None) == limited | {"hidden": (None, None, "dev-3")}
