# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An adoption, and a setting of a whole site, goes to the controller's site that is meant.

Neither has a record that names one of an Omada controller's own sites, and each was made in
the first site the controller lists: a device was adopted into another site, and an 802.1X
setting changed there. The mapping says which one it is or, for a setting without one, the
records that were read from the controller. When neither does, the adapter gets no site: it
refuses the setting, and asks the sites which of them list the device.
"""

from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException, Response

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.omada.adapter import OmadaAdapter
from app.api.v1.endpoints import access_points, controllers, devices
from app.core.crypto import encrypt_credential
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.radius import Dot1xPortConfig, RadiusServerProfile
from app.modules.network.models import Network, WifiNetwork
from app.services import device_live_read
from app.services.radius import RadiusProfileService
from app.services.ztp import AdoptionOrchestrator


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A controller of site A that has several sites of its own, and what it was asked: the
    call and the site the adapter was in."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(device_live_read, "take_device_turn", AsyncMock())
    monkeypatch.setattr(controllers, "take_device_turn", AsyncMock())
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    asked: list[tuple[str, str | None]] = []

    def recorded(name: str) -> Any:
        async def call(self: OmadaAdapter, *_args: Any, **_kwargs: Any) -> AdapterResult:
            asked.append((name, self.get_active_site_id()))
            return AdapterResult.ok({})

        return call

    for name in ("adopt_device", "update_hotspot_config", "update_dot1x_config"):
        monkeypatch.setattr(OmadaAdapter, name, recorded(name))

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
        config={"username": "admin", "password": encrypt_credential("x")},
    )
    db_session.add(ctrl)
    await db_session.commit()
    user = CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )
    return SimpleNamespace(db=db_session, org=org, a=a, b=b, ctrl=ctrl, user=user, asked=asked)


async def _read_from(w: Any, *sites: str) -> None:
    for number, site in enumerate(sites, start=100):
        row = Network(site_id=w.a.id, controller_id=w.ctrl.id, name=site, vlan_id=number)
        row.external_id, row.network_metadata = f"net-{number}", {"_omada_site_id": site}
        w.db.add(row)
    await w.db.commit()


async def _device(w: Any, site: Site, **values: Any) -> Device:
    tail = uuid4().hex[:6].upper()
    device = Device(
        name="new",
        device_type="access_point",
        site_id=site.id,
        controller_id=w.ctrl.id,
        mac_address=f"AA:BB:CC:{tail[:2]}:{tail[2:4]}:{tail[4:]}",
        **values,
    )
    w.db.add(device)
    await w.db.commit()
    return device


async def _zero_touch(w: Any, device: Device) -> str | None:
    """The site of a zero-touch adoption."""
    w.asked.clear()
    job = SimpleNamespace(organization_id=w.org.id, id=uuid4(), triggered_by="manual")
    ztp = AdoptionOrchestrator(ledger_session_factory=lambda: nullcontext(w.db))
    out = await ztp._step_adopt(device, job, w.db)  # type: ignore[arg-type]
    assert out["success"] is True, out
    ((call, site),) = w.asked
    assert call == "adopt_device"
    return site


async def test_of_a_mapped_site_it_is_the_mapped_one(w: Any) -> None:
    w.ctrl.site_mappings = {"o1": str(w.a.id), "o2": str(w.b.id)}
    await w.db.commit()

    assert await _zero_touch(w, await _device(w, w.b)) == "o2"
    assert await _zero_touch(w, await _device(w, w.a)) == "o1"


async def test_the_records_name_no_site_for_an_adoption(w: Any) -> None:
    """E671: without a mapping the sync reads one of the sites, and the records say nothing
    else. A device that waits in several was adopted into that one."""
    await _read_from(w, "o2", "o2")
    device = await _device(w, w.a)

    assert await _zero_touch(w, device) is None
    await devices.adopt_device(device.id, w.user, w.db)
    await access_points.adopt_ap(str((await _device(w, w.a)).id), w.db, w.user)
    assert w.asked[1:] == [("adopt_device", None)] * 2


async def test_the_site_stored_with_a_waiting_device_does_not_name_it(w: Any) -> None:
    """Review of the merged sync round, point 2: the discovery stores one of the sites that
    list the device. Where it is adopted without a mapped one:
    ``test_writes_reach_the_devices_own_site``."""
    w.ctrl.site_mappings = {"o1": str(w.a.id), "o2": str(w.b.id)}
    device = await _device(w, w.b, device_metadata={"_omada_site_id": "o1"})
    assert await _zero_touch(w, device) == "o2"
    await devices.adopt_device(device.id, w.user, w.db)
    ap = await _device(w, w.b, device_metadata={"_omada_site_id": "o1"})
    await access_points.adopt_ap(str(ap.id), w.db, w.user)
    assert w.asked[1:] == [("adopt_device", "o2")] * 2

    w.ctrl.site_mappings = None
    await w.db.commit()
    another = await _device(w, w.b, device_metadata={"_omada_site_id": "o1"})
    assert await _zero_touch(w, another) is None


@pytest.mark.parametrize("read_from", [(), ("o1", "o2")])
async def test_it_is_not_guessed(w: Any, read_from: tuple[str, ...]) -> None:
    """Then the adapter refuses (``test_a_change_needs_a_named_site``)."""
    await _read_from(w, *read_from)

    assert await _zero_touch(w, await _device(w, w.a)) is None


async def test_a_site_that_is_not_mapped_does_not_get_the_controllers_own(w: Any) -> None:
    """The records are of site A; which site is B here, nobody said."""
    await _read_from(w, "o1")

    assert await _zero_touch(w, await _device(w, w.b)) is None


async def test_a_device_is_adopted_there_from_its_page(w: Any) -> None:
    w.ctrl.site_mappings = {"o1": str(w.b.id), "o2": str(w.a.id)}
    await w.db.commit()
    first, second = (await _device(w, w.a)).id, (await _device(w, w.a)).id
    w.db.expunge_all()  # A request has read nothing yet

    await devices.adopt_device(first, w.user, w.db)
    await access_points.adopt_ap(str(second), w.db, w.user)

    assert w.asked == [("adopt_device", "o2")] * 2


async def test_a_setting_of_a_site_is_changed_there(w: Any) -> None:
    await _read_from(w, "o2")

    await controllers.update_hotspot_config(w.ctrl.id, {"enabled": True}, w.db, w.user)

    assert w.asked == [("update_hotspot_config", "o2")]


async def test_the_page_shows_the_site_that_it_changes(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _read_from(w, "o2")
    shown: list[str | None] = []

    async def read(self: OmadaAdapter) -> dict[str, Any]:
        shown.append(self.get_active_site_id())
        return {"enabled": True}

    monkeypatch.setattr(OmadaAdapter, "get_hotspot_config", read)

    response = Response()
    await controllers.get_hotspot_config(w.ctrl.id, w.db, w.user, response)

    assert shown == ["o2"]
    assert response.headers["X-Controller-Site"] == "o2"


async def test_a_batch_still_reaches_the_devices_of_every_site(w: Any) -> None:
    """The adapter looks each device up; held to one site, it finds those of that one."""
    await _read_from(w, "o2")

    _, adapter = await controllers._get_controller_and_adapter(w.ctrl.id, w.db, w.user)

    assert adapter.get_active_site_id() is None


async def test_an_802_1x_setting_goes_to_the_site_of_its_ssid(w: Any) -> None:
    w.ctrl.site_mappings = {"o1": str(w.a.id), "o2": str(w.b.id)}
    wifi = WifiNetwork(site_id=w.b.id, controller_id=w.ctrl.id, ssid="staff", external_id="s-1")
    profile = RadiusServerProfile(
        organization_id=w.org.id,
        name="radius",
        host="192.0.2.9",
        shared_secret_encrypted=encrypt_credential("x"),
    )
    w.db.add_all([wifi, profile])
    await w.db.flush()
    config = Dot1xPortConfig(
        controller_id=w.ctrl.id, radius_profile_id=profile.id, wifi_network_id=wifi.id
    )
    w.db.add(config)
    await w.db.commit()

    out = await RadiusProfileService(w.db).push_dot1x_config(config.id)

    assert out["success"] is True, out
    assert w.asked == [("update_dot1x_config", "o2")]


@pytest.mark.parametrize("what", ["hotspot", "captive_portal"])
async def test_a_portals_secrets_are_hidden_and_not_sent_back(
    w: Any, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E1431: every reader got them, where the 802.1X settings hide theirs."""
    await _read_from(w, "o2")
    stored = {"authType": 2, "simplePassword": "guest-word", "radius": {"secret": "rad-word"}}
    monkeypatch.setattr(OmadaAdapter, f"get_{what}_config", AsyncMock(return_value=stored))

    get = getattr(controllers, f"get_{what}_config")
    shown = await get(w.ctrl.id, w.db, w.user, Response())
    assert shown == {"authType": 2, "simplePassword": "***", "radius": {"secret": "***"}}

    change = AsyncMock()
    monkeypatch.setattr(OmadaAdapter, f"update_{what}_config", change)
    with pytest.raises(HTTPException) as refused:
        await getattr(controllers, f"update_{what}_config")(w.ctrl.id, shown, w.db, w.user)
    assert refused.value.status_code == 422
    change.assert_not_awaited()
