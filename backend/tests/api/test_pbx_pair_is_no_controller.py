# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""What is no controller of a site's VLANs and Wi-Fi does not count as one.

The row that ties a PBX's changes to it (E1514).

Staging the first change of a FreePBX makes a ``controllers`` row with the PBX's id
(``paired_from: voip.pbx``) and no login. From then on a site with one controller had two:
every VLAN and WiFi write there was refused ("This site has 2 controllers"), roaming could
be sent to the PBX, it used up the controller quota, and the pages counted it, as in
"6/7 connected".

And one whose vendor has none (E1519): a Proxmox host or a storage box beside the Omada
controller made "2 controllers" as well, a firewall did for the Wi-Fi. Real PostgreSQL.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from app.api.v1.endpoints import analytics, dashboard, discovery, network, organizations, sites
from app.core.config import settings
from app.core.dependencies import CurrentUser
from app.models.core import Controller, ControllerStatus, Organization, Site, User
from app.models.devices import Device
from app.modules.network.models import Network, WifiNetwork
from app.services.organization import OrganizationService
from app.services.roaming import RoamingAnalyticsService

PAIR = {"paired_from": "voip.pbx"}


@pytest_asyncio.fixture
async def place(db_session: Any) -> SimpleNamespace:
    """A site with one controller and the row of a PBX; its user may read everything."""
    org = Organization(name="Pair", slug="pair-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Main", slug="main-" + uuid4().hex[:8])
    db_session.add(site)
    await db_session.flush()
    real = Controller(
        site_id=site.id,
        name="switches",
        controller_type="omada",
        host="192.0.2.1",
        port=443,
        status=ControllerStatus.CONNECTED,
        config={},
    )
    pair = Controller(
        site_id=site.id,
        name="lab-freepbx",
        controller_type="freepbx",
        host="192.0.2.16",
        port=443,
        sync_enabled=False,
        config=PAIR,
    )
    db_session.add_all([real, pair])
    await db_session.flush()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin", is_active=True),
        permissions=["analytics:read", "site:read", "controller:read", "discovery:run"],
    )
    return SimpleNamespace(db=db_session, org=org, site=site, real=real, pair=pair, user=user)


async def test_the_sites_one_controller_is_found(place: SimpleNamespace) -> None:
    found = await network._site_controller(place.db, place.site.id, "VLAN")
    assert found is not None and found.id == place.real.id


async def test_two_real_controllers_are_still_refused(place: SimpleNamespace) -> None:
    place.pair.controller_type = "opnsense"
    place.pair.config = {"paired_from": "firewall.gateway"}
    await place.db.flush()
    with pytest.raises(network.ControllerRefusedError):
        await network._site_controller(place.db, place.site.id, "VLAN")


async def _beside_it(place: SimpleNamespace, kind: str) -> Controller:
    """The PBX's row becomes a controller of ``kind``."""
    place.pair.controller_type, place.pair.config = kind, {}
    await place.db.flush()
    return place.pair


@pytest.mark.parametrize(
    ("kind", "vlan", "wifi"),
    [
        ("proxmox", True, True),
        ("truenas", True, True),
        ("a plugin's", True, True),
        ("opnsense", False, True),
        ("mikrotik", False, True),
        ("unifi", False, False),
    ],
)
async def test_a_controller_that_takes_none_leaves_the_other_one(
    place: SimpleNamespace, kind: str, vlan: bool, wifi: bool
) -> None:
    await _beside_it(place, kind)
    for what, found in (("VLAN", vlan), ("SSID", wifi)):
        if found:
            one = await network._site_controller(place.db, place.site.id, what)
            assert one is not None and one.id == place.real.id
        else:
            with pytest.raises(network.ControllerRefusedError, match="2 controllers"):
                await network._site_controller(place.db, place.site.id, what)


async def test_a_site_without_a_network_controller_has_none(place: SimpleNamespace) -> None:
    """Its record is FreeSDN's own, as at a site with no controller at all."""
    place.real.controller_type = "proxmox"
    await place.db.flush()
    assert await network._site_controller(place.db, place.site.id, "VLAN") is None


@pytest.mark.parametrize(("own_vlan", "columns"), [(False, 1), (True, 2)])
async def test_a_host_without_vlans_does_not_miss_them(
    place: SimpleNamespace, own_vlan: bool, columns: int
) -> None:
    host = await _beside_it(place, "proxmox")
    owners = [place.real, host] if own_vlan else [place.real]
    place.db.add_all(
        Network(site_id=place.site.id, controller_id=c.id, name="cameras", vlan_id=30)
        for c in owners
    )
    await place.db.flush()
    seen = await network.get_vlan_alignment(str(place.site.id), place.db, place.user)
    assert (seen.total_controllers, seen.alignment_score) == (columns, 1.0)
    assert [item.all_aligned for item in seen.items] == [True]


@pytest.mark.parametrize(
    ("kind", "asked"), [("opnsense", ["switches"]), ("unifi", [])], ids=["firewall", "two Wi-Fi"]
)
async def test_roaming_goes_to_the_one_wifi_controller(
    place: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, kind: str, asked: list[str]
) -> None:
    """The first row of the site was taken, whatever it was."""
    other = await _beside_it(place, kind)
    wifi = WifiNetwork(site_id=place.site.id, ssid="office", external_id="ssid-1")
    place.db.add(wifi)
    await place.db.flush()
    built: list[str] = []

    def _build(controller: Controller, *_a: Any, **_k: Any) -> Any:
        built.append(controller.name)
        raise RuntimeError("stop once the controller is chosen")

    monkeypatch.setattr("app.services.adapter_factory.build_adapter_for_controller", _build)
    await RoamingAnalyticsService(place.db).push_roaming_config(wifi.id, {"minimum_rssi": -70})
    assert built == asked and other.name not in built


async def test_no_page_counts_it(place: SimpleNamespace) -> None:
    db, user = place.db, place.user
    paged = {"page": 1, "per_page": 20}
    fleet = await analytics.get_enterprise_analytics(
        hours=24, site_id=None, session=db, user=user
    )
    compared = (await analytics.get_sites_comparison(db, user))["sites"][0]["controllers"]
    org_page = await organizations.get_organization_dashboard(place.org.id, db, user)
    dashboard._dashboard_cache.clear()
    summary = await dashboard.get_dashboard_stats(user, db, site_id=None)
    counted = {
        "analytics": len(fleet["controllers"]),
        "comparison": compared["total"],
        "sites": (await sites.list_sites(db, user, search=None, **paged)).items[0].controller_count,
        "site": (await sites.get_site(place.site.id, db, user)).controller_count,
        "organization": org_page.controller_count,
        "its sites": org_page.recent_sites[0].controller_count,
        "dashboard": summary.controllers,
    }
    assert counted == dict.fromkeys(counted, 1)


async def test_it_uses_up_no_quota(
    place: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "ENFORCE_ORG_QUOTAS", True)
    service = OrganizationService(place.db)
    monkeypatch.setattr(service, "get_quota", lambda _tier: SimpleNamespace(max_controllers=2))
    await service._check_quota(place.org.id, "controllers")
    with pytest.raises(HTTPException) as full:
        await service._check_quota(place.org.id, "controllers", increment=2)
    assert "current: 1" in full.value.detail


@pytest.mark.parametrize(
    ("which", "values", "said"),
    [
        ("pair", {}, "managed under VoIP"),
        ("real", {"is_active": False}, "disabled"),
        ("real", {"status": ControllerStatus.SYNCING}, "already running"),
    ],
    ids=["a PBX", "disabled", "syncing"],
)
async def test_a_discovery_that_would_do_nothing_is_not_started(
    place: SimpleNamespace, which: str, values: dict[str, Any], said: str
) -> None:
    """E1513: the answer was "started", nothing ran, and the page waited for an event."""
    row = getattr(place, which)
    for name, value in values.items():
        setattr(row, name, value)
    await place.db.flush()
    later = MagicMock()
    for sync in (False, True):
        with pytest.raises(HTTPException) as refused:
            await discovery.discover_controller(row.id, place.user, place.db, later, sync=sync)
        assert refused.value.status_code == 409
        assert said in refused.value.detail
    later.add_task.assert_not_called()


async def test_a_discovery_that_can_run_is_started(place: SimpleNamespace) -> None:
    later = MagicMock()
    answer = await discovery.discover_controller(place.real.id, place.user, place.db, later)
    assert answer["status"] == "started"
    assert [call.args[1] for call in later.add_task.call_args_list] == [place.real.id]


async def test_a_run_the_caller_waits_for_holds_no_transaction(
    place: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1518: a run of ten minutes ended with a connection PostgreSQL had closed."""
    held: list[bool] = []

    async def _run(service: Any, _controller_id: UUID) -> dict[str, Any]:
        held.append(service.db.in_transaction())
        return {}

    monkeypatch.setattr(discovery.DiscoveryService, "discover_controller", _run)
    answer = await discovery.discover_controller(
        place.real.id, place.user, place.db, MagicMock(), sync=True
    )
    assert (answer["status"], held) == ("completed", [False])


async def test_a_device_nobody_could_tell_is_not_rated_as_offline(place: SimpleNamespace) -> None:
    """E1516: with 1 online, 1 offline and 2 unknown the share read 25 %."""

    async def share() -> tuple[Any, Any]:
        fleet = await analytics.get_enterprise_analytics(
            hours=24, site_id=None, session=place.db, user=place.user
        )
        row = (await analytics.get_sites_comparison(place.db, place.user))["sites"][0]
        return fleet["sites"][0]["health"], row["devices"]["online_pct"]

    def add(site_id: UUID, *states: str) -> None:
        place.db.add_all(
            Device(site_id=site_id, name=f"d{n}", device_type="switch", status=state)
            for n, state in enumerate(states)
        )

    add(place.site.id, "unknown", "unknown")
    await place.db.flush()
    assert await share() == (None, None)
    add(place.site.id, "online", "offline")
    await place.db.flush()
    assert await share() == (50.0, 50.0)
