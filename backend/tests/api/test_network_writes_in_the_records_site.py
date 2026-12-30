# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN, SSID or client of a controller's second site is changed in that site.

The deep sync imports the records of every mapped Omada site (E236), and the pages wrote
them in the site an Omada adapter works in by itself, the first: a deleted VLAN of the
second site was "already gone" there, its record went and the VLAN stayed; a block did
nothing. Where the site cannot be told, nothing is sent and the answer says why.

The controller is a stand-in with an object store per site; nothing is contacted.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.api.v1.endpoints import network
from app.models.core import Controller, Organization, Site
from app.models.devices import Device, DeviceClient
from app.modules.network.models import Network, WifiNetwork


class _Omada:
    """Each of its sites has VLANs, SSIDs and clients of its own; it works in the first
    until it is told another."""

    def __init__(self, sites: dict[str, set[str]]) -> None:
        self.sites = sites
        self.site = next(iter(sites))
        self.changed: list[tuple[str, str, str]] = []

    async def __aenter__(self) -> _Omada:
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    async def get_sites(self) -> list[dict[str, Any]]:
        return [{"id": s, "name": s} for s in self.sites]

    def set_active_site(self, site_id: str) -> None:
        self.site = site_id

    async def _list(self, site: str | None = None) -> Any:
        return AdapterResult.ok([{"id": ref} for ref in sorted(self.sites[site or self.site])])

    get_vlans = _list
    get_ssids = _list

    async def _change(self, what: str, ref: str) -> Any:
        if ref not in self.sites[self.site]:
            return AdapterResult.fail("not found", error_code="NOT_FOUND")
        self.changed.append((what, self.site, ref))
        return AdapterResult.ok({"id": ref})

    async def create_vlan(self, vlan_id: int, _name: str, **_more: Any) -> Any:
        self.sites[self.site].add(f"net-{vlan_id}")
        return await self._change("create_vlan", f"net-{vlan_id}")

    async def delete_vlan(self, ref: str) -> Any:
        return await self._change("delete_vlan", ref)

    async def delete_ssid(self, ref: str, **_kwargs: Any) -> Any:
        return await self._change("delete_ssid", ref)

    async def toggle_ssid(self, ref: str, _enabled: bool) -> Any:
        return await self._change("toggle_ssid", ref)

    async def update_ssid_config(self, ref: str, _config: dict[str, Any]) -> Any:
        return await self._change("update_ssid_config", ref)

    async def block_client(self, mac: str) -> Any:
        return await self._change("block_client", mac)

    async def unblock_client(self, mac: str) -> Any:
        return await self._change("unblock_client", mac)


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A controller of site A whose own sites o1 and o2 are A and B here, with a VLAN, an
    SSID and a client of B, which the controller has in o2."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="Two sites", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    a, b = (Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("A", "B"))
    db_session.add_all([a, b])
    await db_session.flush()
    ctrl = Controller(
        name="omada",
        controller_type="omada",
        host="192.0.2.80",
        port=8043,
        site_id=a.id,
        config={},
        site_mappings={"o1": str(a.id), "o2": str(b.id)},
    )
    db_session.add(ctrl)
    await db_session.flush()
    tail = uuid4().hex[:4].upper()
    ap = Device(
        name="ap2",
        device_type="access_point",
        site_id=b.id,
        controller_id=ctrl.id,
        mac_address=f"AA:BB:EE:01:{tail[:2]}:{tail[2:]}",
        device_metadata={"_omada_site_id": "o2"},
    )
    vlan = Network(
        site_id=b.id, controller_id=ctrl.id, name="cameras", vlan_id=30, external_id="net-30"
    )
    wifi = WifiNetwork(site_id=b.id, controller_id=ctrl.id, ssid="guests", external_id="ssid-1")
    db_session.add_all([ap, vlan, wifi])
    await db_session.flush()
    client = DeviceClient(device_id=ap.id, mac_address=f"AA:BB:EE:02:{tail[:2]}:{tail[2:]}")
    db_session.add(client)
    await db_session.commit()
    omada = _Omada({"o1": {"net-1"}, "o2": {"net-30", "ssid-1", client.mac_address}})

    async def _adapter(_ctrl: Any) -> _Omada:
        return omada

    monkeypatch.setattr(network, "_get_adapter_for_controller", _adapter)
    monkeypatch.setattr(
        "app.services.adapter_factory.build_adapter_for_controller", lambda *_a, **_k: omada
    )
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=org.id,
        is_superuser=True,
        role="super_admin",
        can_access_site=lambda _site_id: True,
    )
    return SimpleNamespace(
        db=db_session, ctrl=ctrl, ap=ap, vlan=vlan, wifi=wifi, client=client, omada=omada, user=user
    )


async def _delete(w: Any, kind: str) -> dict[str, Any]:
    row = w.vlan if kind == "vlan" else w.wifi
    call = network.delete_vlan if kind == "vlan" else network.delete_wifi
    out = await call(str(row.id), session=w.db, _user=w.user, local_only=False)
    await w.db.refresh(row)
    return out


@pytest.mark.parametrize(
    ("kind", "sent"),
    [("vlan", ("delete_vlan", "o2", "net-30")), ("wifi", ("delete_ssid", "o2", "ssid-1"))],
)
async def test_a_delete_reaches_the_second_site(w: Any, kind: str, sent: Any) -> None:
    """Review point 1: "not found" in the first site was taken for already deleted."""
    out = await _delete(w, kind)

    assert w.omada.changed == [sent]
    assert (out["success"], out["controller_warning"]) == (True, None)
    assert (w.vlan if kind == "vlan" else w.wifi).deleted_at is not None


async def _at_home(w: Any, read_from: list[str], vlan_id: int = 30) -> Network:
    """A VLAN of the controller's own site, which nobody mapped, on a controller whose
    records were read from these sites of its own."""
    w.ctrl.site_mappings = {}
    for number, site in enumerate(read_from, start=100):
        row = Network(
            site_id=w.ctrl.site_id,
            controller_id=w.ctrl.id,
            name=f"read {number}",
            vlan_id=number,
            external_id=f"net-{number}",
            network_metadata={"_omada_site_id": site},
        )
        w.db.add(row)
    vlan = Network(site_id=w.ctrl.site_id, controller_id=w.ctrl.id, name="cameras", vlan_id=vlan_id)
    w.db.add(vlan)
    await w.db.commit()
    return vlan


async def test_a_record_is_changed_in_the_site_it_was_read_from(w: Any) -> None:
    """Review point 9: nobody mapped the controller, whose first site is another one by now.
    The VLAN was looked for there, and "not found" was taken for already deleted."""
    row = await _at_home(w, [])
    row.external_id, row.network_metadata = "net-30", {"_omada_site_id": "o2"}
    await w.db.commit()

    out = await network.delete_vlan(str(row.id), session=w.db, _user=w.user, local_only=False)

    assert w.omada.changed == [("delete_vlan", "o2", "net-30")]
    assert (out["success"], out["controller_warning"]) == (True, None)


async def _mapped_anew(w: Any) -> None:
    """The VLAN and the access point of site B were read in o2, which is a third site's
    since; o1 is B's now. No sync ran yet."""
    w.vlan.network_metadata = {"_omada_site_id": "o2"}
    a = await w.db.get(Site, w.ctrl.site_id)
    third = Site(name="C", slug=uuid4().hex, organization_id=a.organization_id)
    w.db.add(third)
    await w.db.flush()
    w.ctrl.site_mappings = {"o1": str(w.vlan.site_id), "o2": str(third.id)}
    await w.db.commit()


async def test_a_record_of_a_site_that_is_mapped_elsewhere_now_is_not_sent(w: Any) -> None:
    """E1572: whoever may change site B deleted the VLAN of a site that is C's now."""
    await _mapped_anew(w)

    out = await _delete(w, "vlan")

    assert w.omada.changed == []
    assert (out["success"], out["record_kept"]) == (False, True)
    assert "mapped to another site" in out["reason"] and "Run a sync" in out["reason"]
    assert w.vlan.deleted_at is None


@pytest.mark.parametrize("action", ["block", "unblock"])
async def test_a_client_of_a_site_that_is_mapped_elsewhere_now_is_left(w: Any, action: str) -> None:
    """E1572: the same for a client, which goes by the site of its device."""
    await _mapped_anew(w)

    with pytest.raises(HTTPException) as refused:
        await getattr(network, f"{action}_client")(str(w.client.id), session=w.db, _user=w.user)

    assert refused.value.status_code == 409
    assert "mapped to another site" in refused.value.detail
    assert w.omada.changed == []


@pytest.mark.parametrize("mapped", ["not", "to the controller's site"])
@pytest.mark.parametrize("action", ["block", "unblock"])
async def test_a_client_of_a_device_that_a_rule_put_into_its_site_is_reached(
    w: Any, action: str, mapped: str
) -> None:
    """Review of 12-29: a zero-touch rule keeps the access point in site B, and no sync moves
    it, so "run a sync" and "map the site" were no way out for its clients."""
    w.ctrl.site_mappings = {} if mapped == "not" else {"o2": str(w.ctrl.site_id)}
    device = await w.db.get(Device, w.client.device_id)
    device.discovery_data = {**(device.discovery_data or {}), "site_assigned": True}
    await w.db.commit()

    out = await getattr(network, f"{action}_client")(str(w.client.id), session=w.db, _user=w.user)

    assert out["success"] is True
    assert w.omada.changed == [(f"{action}_client", "o2", w.client.mac_address)]


@pytest.mark.parametrize("stored", ["taken away", "names no site"])
@pytest.mark.parametrize("own_sites", [1, 2])
@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_a_record_of_a_site_whose_mapping_was_taken_away_is_not_sent(
    w: Any, kind: str, own_sites: int, stored: str
) -> None:
    """Review of 2026-12-29: o2 is the controller's own site's then, which is A here, as the
    discovery has it. Whoever may change B still changed it."""
    w.vlan.network_metadata = {"_omada_site_id": "o2"}
    w.ctrl.site_mappings = {} if stored == "taken away" else {"o2": "branch"}
    await w.db.commit()
    if own_sites == 1:
        del w.omada.sites["o1"]

    out = await _delete(w, kind)

    assert w.omada.changed == []
    assert (out["success"], out["record_kept"]) == (False, True)
    assert "Add it to the controller's site mapping" in out["reason"]


@pytest.mark.parametrize("stored", ["as it is", "in capitals", "no site's", "not mapped"])
async def test_the_site_a_record_was_read_from_is_told_without_asking(
    w: Any, monkeypatch: pytest.MonkeyPatch, stored: str
) -> None:
    """E1572: the mapping is FreeSDN's own; the controller is not asked for its sites. One
    that names no other site changes nothing."""
    w.vlan.network_metadata = {"_omada_site_id": "o2"}
    here = str(w.vlan.site_id)
    to = {"as it is": here, "in capitals": here.upper(), "no site's": "branch"}
    w.ctrl.site_mappings = {"o2": to[stored]} if stored in to else {}
    if stored in ("no site's", "not mapped"):  # then it is the controller's own site's
        w.ctrl.site_id = w.vlan.site_id
    await w.db.commit()
    listed: list[str] = []

    async def _sites() -> list[dict[str, Any]]:
        listed.append("asked")
        return []

    monkeypatch.setattr(w.omada, "get_sites", _sites)

    out = await _delete(w, "vlan")

    assert out["success"] is True and listed == []
    assert w.omada.changed == [("delete_vlan", "o2", "net-30")]


async def test_a_new_vlan_goes_where_the_controllers_records_come_from(w: Any) -> None:
    """Review point 9: it was made in the first site the controller lists."""
    row = await _at_home(w, ["o2", "o2"], vlan_id=40)

    out = await network._push_vlan_to_controller(w.db, row, "create")

    assert w.omada.changed == [("create_vlan", "o2", "net-40")]
    assert out["controller_synced"] is True


@pytest.mark.parametrize("read_from", [[], ["o1", "o2"]])
async def test_a_new_vlan_waits_for_the_site_mapping(w: Any, read_from: list[str]) -> None:
    """Review point 9: nothing says which of the controller's sites is meant."""
    row = await _at_home(w, read_from, vlan_id=40)

    out = await network._push_vlan_to_controller(w.db, row, "create")

    assert w.omada.changed == []
    assert out["controller_synced"] is False
    assert "Add it to the controller's site mapping" in out["controller_warning"]


async def test_a_controller_with_one_site_needs_no_mapping(w: Any) -> None:
    """Review point 9: there is nothing to choose, also before the first sync."""
    row = await _at_home(w, [], vlan_id=40)
    del w.omada.sites["o2"]

    await network._push_vlan_to_controller(w.db, row, "create")

    assert w.omada.changed == [("create_vlan", "o1", "net-40")]


async def test_an_ssid_nobody_mapped_is_found_by_its_id(w: Any) -> None:
    """Review point 9: an SSID's record names no site; the controller's lists do."""
    await _at_home(w, [])
    w.wifi.site_id = w.ctrl.site_id
    await w.db.commit()

    out = await _delete(w, "wifi")

    assert w.omada.changed == [("delete_ssid", "o2", "ssid-1")]
    assert out["success"] is True


@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_a_record_of_a_site_that_is_not_mapped_is_kept(w: Any, kind: str) -> None:
    """Review point 1: which of the controller's sites it is in cannot be told, so
    nothing is sent, the record stays, and the answer says what to do."""
    w.ctrl.site_mappings = {"o1": str(w.ctrl.site_id)}
    await w.db.commit()

    out = await _delete(w, kind)

    assert w.omada.changed == []
    assert (out["success"], out["record_kept"]) == (False, True)
    assert "not mapped to a site of this controller" in out["reason"]
    assert (w.vlan if kind == "vlan" else w.wifi).deleted_at is None


async def test_of_two_sites_mapped_to_one_the_one_that_holds_it_is_used(w: Any) -> None:
    """Review point 1: both of the controller's sites are site B here."""
    b = str(w.vlan.site_id)
    w.ctrl.site_mappings = {"o1": b, "o2": b}
    await w.db.commit()

    out = await _delete(w, "vlan")

    assert w.omada.changed == [("delete_vlan", "o2", "net-30")]
    assert out["success"] is True


async def test_one_that_neither_of_the_two_holds_is_not_taken_for_deleted(w: Any) -> None:
    """Review point 1: the ids differ, so no site can be told; "not found" is not said."""
    b = str(w.vlan.site_id)
    w.ctrl.site_mappings = {"o1": b, "o2": b}
    w.omada.sites["o2"].discard("net-30")
    await w.db.commit()

    out = await _delete(w, "vlan")

    assert (out["success"], out["record_kept"]) == (False, True)
    assert "Several sites of this controller" in out["reason"]
    # Review, point 8: and it says what to do.
    assert "keep only that one in the controller's site mapping" in out["reason"]
    assert w.vlan.deleted_at is None


async def test_an_ssid_is_switched_in_its_own_site(w: Any) -> None:
    """Review point 1: the switch of a second site's SSID was "not found"."""
    out = await network.toggle_wifi(
        str(w.wifi.id), network.WifiToggleIn(enabled=False), session=w.db, _user=w.user
    )

    assert w.omada.changed == [("toggle_ssid", "o2", "ssid-1")]
    assert (out.enabled, out.controller_warning) == (False, None)


async def test_a_roaming_change_is_sent_to_the_ssids_own_site(w: Any) -> None:
    """Review point 1: services/roaming.py built the adapter without a site as well."""
    from app.services.roaming import RoamingAnalyticsService

    await RoamingAnalyticsService(w.db).push_roaming_config(w.wifi.id, {"fast_roaming": True})

    assert w.omada.changed == [("update_ssid_config", "o2", "ssid-1")]


@pytest.mark.parametrize("action", ["block", "unblock"])
async def test_a_client_is_blocked_in_the_site_of_its_device(w: Any, action: str) -> None:
    """Review point 1: the controller blocks a client per site."""
    call = getattr(network, f"{action}_client")

    out = await call(str(w.client.id), session=w.db, _user=w.user)

    assert out["success"] is True
    assert w.omada.changed == [(f"{action}_client", "o2", w.client.mac_address)]


async def test_a_client_whose_site_cannot_be_told_is_not_shown_as_blocked(w: Any) -> None:
    """Review point 1: a 409 with the reason, and no "blocked" beside a client that is
    still on the network."""
    w.ap.device_metadata = {}
    w.ctrl.site_mappings = {"o1": str(w.ctrl.site_id)}
    await w.db.commit()

    with pytest.raises(HTTPException) as refused:
        await network.block_client(str(w.client.id), session=w.db, _user=w.user)

    assert refused.value.status_code == 409
    assert "not mapped to a site of this controller" in refused.value.detail
    assert w.omada.changed == []
    stored = await w.db.scalar(
        select(DeviceClient.client_metadata).where(DeviceClient.id == w.client.id)
    )
    assert not (stored or {}).get("blocked")


@pytest.mark.parametrize("action", ["block", "unblock"])
async def test_a_block_is_saved_beside_what_the_client_already_has(w: Any, action: str) -> None:
    """E582: the stored object was changed in place, which is no change to the database: a
    client with any data of its own was blocked on the controller and never shown so."""
    w.client.client_metadata = {"vendor": "Example", "blocked": action == "unblock"}
    await w.db.commit()

    await getattr(network, f"{action}_client")(str(w.client.id), session=w.db, _user=w.user)

    stored = await w.db.scalar(
        select(DeviceClient.client_metadata).where(DeviceClient.id == w.client.id)
    )
    assert stored == {"vendor": "Example", "blocked": action == "block"}


@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_a_record_of_a_mapped_site_finds_its_controller(w: Any, kind: str) -> None:
    """Review, point 8: site B has no controller of its own; o2 of site A's controller is
    B. The new record's write found none and was answered as synced, with nothing sent."""
    row = w.vlan if kind == "vlan" else w.wifi
    row.controller_id = None
    await w.db.commit()

    out = await _delete(w, kind)

    assert [call[1] for call in w.omada.changed] == ["o2"]
    assert (out["success"], out["controller_warning"]) == (True, None)


async def test_a_site_nobody_maps_still_has_no_controller(w: Any) -> None:
    """Review, point 8: a record of a site without any controller is FreeSDN's own."""
    w.vlan.controller_id = None
    w.ctrl.site_mappings = {"o1": str(w.ctrl.site_id)}
    await w.db.commit()

    out = await _delete(w, "vlan")

    assert w.omada.changed == []
    assert out["success"] is True


async def test_a_sites_own_controller_comes_before_one_that_maps_it(w: Any) -> None:
    """Review, point 8: the write keeps going where it went before."""
    own = Controller(
        name="own", controller_type="unifi", host="192.0.2.81", port=443, site_id=w.vlan.site_id
    )
    w.db.add(own)
    await w.db.commit()

    assert (await network._site_controller(w.db, w.vlan.site_id, "VLAN")).id == own.id


async def test_a_controller_with_a_stored_null_mapping_is_read_as_unmapped(w: Any) -> None:
    """Review of the third round, point 6: a PATCH may store ``site_mappings: null``. Every
    VLAN and SSID write of a site without a controller answered 500 then, and so did the
    list of controllers."""
    from app.schemas.core import ControllerResponse

    w.ctrl.config = {**w.ctrl.config, "site_mappings": None}
    await w.db.commit()

    assert await network._site_controller(w.db, w.vlan.site_id, "VLAN") is None
    await w.db.refresh(w.ctrl)
    assert ControllerResponse.model_validate(w.ctrl).site_mappings == {}
