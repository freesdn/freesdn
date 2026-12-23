# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An Omada 6.3 controller's port profiles become FreeSDN's records with their VLANs and
PoE (E384): the real adapter and the real sync against PostgreSQL. Only the client's two
reads are replaced, with rows in the shape of the lab controller's (``PROFILE`` in
tests/adapters/omada/test_lan_writes_on_6_3.py).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import OmadaApiError
from app.models.core import Controller, Organization, Site
from app.modules.network.models import Network, PortProfile
from app.services import controller_sync

_NETWORKS = [
    {"id": "net-lan", "name": "LAN", "purpose": "interface", "vlan": 1},
    {"id": "net-cams", "name": "cams", "purpose": "vlan", "vlan": 20},
    {"id": "net-phones", "name": "phones", "purpose": "vlan", "vlan": 30},
]


#: A voice network that is switched off.
_VOICE_OFF = {"voiceNetworkEnable": False, "voiceNetworkId": "net-phones"}


def _profile(name: str, poe: int, native: str, tagged: list[str] | None) -> dict[str, Any]:
    row = {"id": f"prof-{name}", "name": name, "type": 2, "poe": poe, "spanningTreeEnable": True}
    return {**row, "nativeNetworkId": native, "tagNetworkIds": tagged}


async def _world(db_session: Any) -> tuple[Controller, Site, OmadaAdapter]:
    org = Organization(name="omada profiles", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada", site_id=site.id, controller_type="omada", host="192.0.2.71", port=8043
    )
    db_session.add(ctrl)
    await db_session.flush()
    adapter = OmadaAdapter(host="192.0.2.71", username="u", password="p", site_id="omada-s")
    networks = AsyncMock(return_value=_NETWORKS)
    adapter._client.get_networks = networks  # type: ignore[method-assign]
    adapter._client.get_networks_fresh = networks  # type: ignore[method-assign]
    return ctrl, site, adapter


async def test_a_6_3_profile_is_imported_with_its_vlans_and_poe(db_session: Any) -> None:
    """E384: the network ids and the PoE number were not read, so the profile came in
    without them, was applied in part and reported done. An id FreeSDN has no VLAN for
    makes that part unknown, not empty, and so does the profile "All" without a list."""
    ctrl, site, adapter = await _world(db_session)
    adapter._client.get_port_profiles = AsyncMock(  # type: ignore[method-assign]
        return_value=[
            _profile("cams", 1, "net-cams", ["net-phones"]),
            _profile("desk", 0, "net-lan", []),
            _profile("half", 2, "net-gone", ["net-phones", "net-gone"]),
            {**_profile("All", 2, "net-lan", []), "networkTagsSetting": 0},
            {**_profile("phone", 1, "net-lan", []), "voiceNetworkId": "net-phones"},
            {**_profile("lost", 1, "net-lan", []), "voiceNetworkId": "net-gone"},
            {**_profile("mute", 1, "net-lan", []), **_VOICE_OFF},
        ]
    )

    await controller_sync._sync_networks(db_session, adapter, ctrl, site.id)
    await controller_sync._sync_port_profiles(db_session, adapter, ctrl, site.id)
    await db_session.commit()

    found = await db_session.execute(
        select(PortProfile).where(PortProfile.controller_id == ctrl.id)
    )
    rows = {p.name: p for p in found.scalars()}
    assert {n: (p.native_vlan, p.tagged_vlans, p.poe_enabled) for n, p in rows.items()} == {
        "cams": (20, [30], True),
        "desk": (1, [], False),
        "half": (None, None, None),
        "All": (1, None, None),
        **dict.fromkeys(("phone", "lost", "mute"), (1, [], True)),
    }
    # The voice VLAN too: such a profile was applied without it and reported done.
    voice = {
        n: (p.voice_vlan, (p.profile_metadata or {}).get("voice_network_id"))
        for n, p in rows.items()
    }
    assert {n: v for n, v in voice.items() if v != (None, None)} == {
        "phone": (30, "net-phones"),
        "lost": (None, "net-gone"),
    }
    # What the profile's apply refuses on, instead of writing the rest.
    assert rows["half"].profile_metadata["native_network_id"] == "net-gone"
    assert rows["half"].profile_metadata["tagged_network_ids"] == ["net-phones", "net-gone"]
    # The controller's site goes with a network: a switch port takes only its own site's.
    networks = await db_session.execute(select(Network).where(Network.controller_id == ctrl.id))
    assert {n.network_metadata["_omada_site_id"] for n in networks.scalars()} == {"omada-s"}


@pytest.mark.parametrize(
    ("setting", "tagged", "mode", "vlans"),
    [
        ({"networkTagsSetting": 0}, [], "all", None),
        ({"networkTagsSetting": 0}, ["net-cams"], "all", None),  # a list of before
        ({"networkTagsSetting": 1}, [], "none", []),
        ({"networkTagsSetting": 2}, ["net-cams"], "list", [20]),
        ({"networkTagsSetting": 7}, [], None, None),
        ({"vlanConfigEnable": False, "networkTagsSetting": 1}, [], None, None),
        ({"type": 0}, [], "all", None),  # 5.15 has no setting; its profile "All"
        ({"type": 2}, [], "none", []),
    ],
)
async def test_what_a_profile_tags_comes_from_its_setting(
    db_session: Any,
    setting: dict[str, Any],
    tagged: list[str],
    mode: str | None,
    vlans: list[int] | None,
) -> None:
    """E384, E571: it was read off the name "All", so a profile that allows all VLANs under
    another name came in as one without any, and one called "All" as unknown."""
    ctrl, site, adapter = await _world(db_session)
    for name in ("All", "uplink"):
        row = {**_profile(name, 1, "net-lan", tagged), **setting}
        adapter._client.get_port_profiles = AsyncMock(  # type: ignore[method-assign]
            return_value=[row]
        )
        await controller_sync._sync_port_profiles(db_session, adapter, ctrl, site.id)

        found = await db_session.execute(select(PortProfile).where(PortProfile.name == name))
        stored = found.scalar_one()
        assert (stored.profile_metadata["tagged_mode"], stored.tagged_vlans) == (mode, vlans)


async def test_profiles_whose_networks_cannot_be_read_are_an_error(db_session: Any) -> None:
    """E384: the failed read was an empty list of networks, or of profiles: the sync said
    that all was read, and each stored profile lost its VLANs."""
    ctrl, site, adapter = await _world(db_session)
    adapter._client.get_port_profiles = AsyncMock(  # type: ignore[method-assign]
        return_value=[_profile("cams", 1, "net-cams", ["net-phones"])]
    )
    await controller_sync._sync_port_profiles(db_session, adapter, ctrl, site.id)
    adapter._client.get_networks = AsyncMock(return_value=[])  # type: ignore[method-assign]
    adapter._client.get_networks_fresh = AsyncMock(  # type: ignore[method-assign]
        side_effect=OmadaApiError("the controller did not answer")
    )

    with pytest.raises(OmadaApiError):
        await controller_sync._sync_port_profiles(db_session, adapter, ctrl, site.id)

    found = await db_session.execute(select(PortProfile).where(PortProfile.name == "cams"))
    stored = found.scalar_one()
    assert (stored.native_vlan, stored.tagged_vlans) == (20, [30])
