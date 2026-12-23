# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""802.1X events are stored once and found by their MAC address, from a cloud controller
too, and a roaming change sends what was asked (E389, E390). Real rows in PostgreSQL;
only the adapter's connection and its answers are replaced.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import func, select

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.unifi.adapter import UniFiAdapter
from app.api.v1.endpoints.radius import list_auth_events
from app.core.crypto import encrypt_credential
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.radius import Dot1xAuthEvent, Dot1xPortConfig, RadiusServerProfile
from app.models.staging import AdapterPendingChange
from app.modules.network.models import ClientRoamingEvent, WifiNetwork
from app.services.radius import RadiusProfileService
from app.services.roaming import RoamingAnalyticsService

MAC = "02-00-5E-00-00-0A"  # as Omada writes it
STAMP = int(datetime(2026, 12, 20, 9, 0, tzinfo=UTC).timestamp()) * 1000


@pytest_asyncio.fixture
async def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="radius and roaming", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada",
        site_id=site.id,
        controller_type="omada",
        host="192.0.2.61",
        port=8043,
        config={"username": "events", "password": encrypt_credential("not-a-secret")},
    )
    db_session.add(ctrl)
    await db_session.flush()
    w = SimpleNamespace(org=org, site=site, ctrl=ctrl, events=[], modes=[], sent=[])

    async def _connect(self: OmadaAdapter) -> bool:
        w.modes.append(self.connection_mode)
        return True

    async def _disconnect(self: OmadaAdapter) -> None:
        return None

    async def _events(self: OmadaAdapter, limit: int = 100) -> list[dict[str, Any]]:
        return [dict(e) for e in w.events]

    async def _ssid(self: OmadaAdapter, _ssid: str, config: dict[str, Any]) -> AdapterResult:
        w.sent.append(config)
        return AdapterResult.ok({})

    async def _sites(self: OmadaAdapter) -> list[dict[str, Any]]:
        return [{"id": "site-1"}]

    monkeypatch.setattr(OmadaAdapter, "get_sites", _sites)
    monkeypatch.setattr(OmadaAdapter, "connect", _connect)
    monkeypatch.setattr(OmadaAdapter, "disconnect", _disconnect)
    monkeypatch.setattr(OmadaAdapter, "get_dot1x_auth_events", _events)
    # The adapter's own mapping of the roaming fields runs; its SSID write is kept.
    monkeypatch.setattr(OmadaAdapter, "update_ssid", _ssid)
    return w


def _event(result: str = "success", stamp: int = STAMP) -> dict[str, Any]:
    return {"client_mac": MAC, "auth_result": result, "timestamp": stamp}


async def test_an_event_read_twice_is_stored_once(db_session: Any, world: Any) -> None:
    """E390: the controller gives its last events on every sync, and each was stored again
    every five minutes."""
    service = RadiusProfileService(db_session)
    world.events = [_event(), _event("reject")]

    first = await service.sync_auth_events(world.ctrl.id)
    world.events.append(_event(stamp=STAMP + 60_000))
    second = await service.sync_auth_events(world.ctrl.id)

    assert (first["synced"], second["synced"]) == (2, 1)
    stored = await db_session.scalar(
        select(func.count())
        .select_from(Dot1xAuthEvent)
        .where(Dot1xAuthEvent.controller_id == world.ctrl.id)
    )
    assert stored == 3


async def test_an_event_without_a_readable_time_is_stored_once(db_session: Any, world: Any) -> None:
    """E390: it has the time of the sync, another one each time, so it was stored again
    every five minutes. What else it says tells it from another event."""
    service = RadiusProfileService(db_session)
    refused = {**_event("reject"), "timestamp": None, "username": "ann"}
    world.events = [{**_event(), "timestamp": "yesterday"}, refused, dict(refused)]

    first = await service.sync_auth_events(world.ctrl.id)
    world.events += [{**refused, "username": "bob"}, {**refused, "reject_reason": "expired"}]
    second = await service.sync_auth_events(world.ctrl.id)
    third = await service.sync_auth_events(world.ctrl.id)

    assert (first["synced"], second["synced"], third["synced"]) == (2, 2, 0)


async def test_a_cloud_controllers_events_are_read_through_the_cloud(
    db_session: Any, world: Any
) -> None:
    """E390: the adapter was built without the cloud login and mode."""
    world.ctrl.config = {
        **world.ctrl.config,
        "connection_mode": "cloud",
        "client_id": "cid",
        "client_secret": encrypt_credential("not-a-secret-either"),
        "omada_id": "oid",
    }
    await db_session.flush()

    out = await RadiusProfileService(db_session).sync_auth_events(world.ctrl.id)

    assert out["success"] is True and world.modes == ["cloud"]


async def test_events_are_found_by_a_mac_address_in_any_case(db_session: Any, world: Any) -> None:
    """E390: the filter takes ``aa:bb:..`` and compared it with ``AA-BB-..`` as text."""
    world.events = [_event()]
    await RadiusProfileService(db_session).sync_auth_events(world.ctrl.id)
    db_session.add(
        ClientRoamingEvent(
            organization_id=world.org.id, client_mac=MAC, timestamp=datetime.now(UTC)
        )
    )
    await db_session.commit()
    user = CurrentUser(
        user=User(id=uuid4(), organization_id=world.org.id, role="org_admin"),
        permissions=["*"],
        scoped=False,
    )

    async def _found(mac: str) -> tuple[int, int]:
        events = await list_auth_events(
            client_mac=mac,
            auth_result=None,
            controller_id=None,
            page=1,
            page_size=50,
            session=db_session,
            user=user,
        )
        _rows, roams = await RoamingAnalyticsService(db_session).list_roaming_events(
            world.org.id, client_mac=mac
        )
        return events["total"], roams

    assert await _found("02:00:5e:00:00:0a") == (1, 1)
    assert await _found("02:00:5E:00:00:0A") == (1, 1)
    assert await _found("02:00:5e:00:00:0b") == (0, 0)


@pytest.mark.parametrize(
    ("asked", "sent"),
    [
        # Fast roaming, off in the record, went along and undid the 802.11r just chosen.
        (
            {"roaming_protocol": "802.11r"},
            {"enable11r": True, "enable11k": False, "enable11v": False},
        ),
        ({"minimum_rssi": -70}, {"rssiThreshold": -70, "bandSteeringEnabled": True}),
        ({"fast_roaming": True, "minimum_rssi": None}, {"enable11r": True}),
        ({"fast_roaming": None, "minimum_rssi": -70}, None),
    ],
)
async def test_a_roaming_change_sends_only_what_was_asked(
    db_session: Any, world: Any, asked: dict[str, Any], sent: dict[str, Any] | None
) -> None:
    """E389: the SSID's stored fast roaming went with every change."""
    wifi = WifiNetwork(
        site_id=world.site.id, controller_id=world.ctrl.id, ssid="roam", external_id="ssid-7"
    )
    db_session.add(wifi)
    await db_session.commit()

    out = await RoamingAnalyticsService(db_session).push_roaming_config(wifi.id, asked)

    assert world.sent == [sent or {"rssiThreshold": -70, "bandSteeringEnabled": True}]
    assert out["fast_roaming"] is bool(asked.get("fast_roaming"))


@pytest.mark.parametrize("why", ["it failed before the write", "controller removed"])
async def test_a_roaming_change_that_was_not_sent_is_in_the_log(
    db_session: Any,
    world: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    why: str,
) -> None:
    """E389: the change was saved and answered, and only a debug line said that nothing
    had reached the controller, or nothing did."""
    wifi = WifiNetwork(
        site_id=world.site.id, controller_id=world.ctrl.id, ssid="roam", external_id="ssid-7"
    )
    db_session.add(wifi)
    if why == "controller removed":
        world.ctrl.deleted_at = datetime.now(UTC)
        reason = "no controller for it any more"
    else:
        reason = "ImportError"
        monkeypatch.delattr("app.services.adapter_factory.build_adapter_for_controller")
    await db_session.commit()

    with caplog.at_level("WARNING", logger="app.services.roaming"):
        await RoamingAnalyticsService(db_session).push_roaming_config(
            wifi.id, {"minimum_rssi": -70}
        )

    assert world.sent == []
    assert str(wifi.id) in caplog.text and "not pushed" in caplog.text and reason in caplog.text


@pytest_asyncio.fixture
async def unifi(db_session: Any, world: Any, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The site's controller is a UniFi one, whose adapter has neither 802.1X nor SSID
    settings. What is listed here are its logins."""
    logins: list[str] = []

    async def connect(self: UniFiAdapter) -> bool:
        logins.append(self.host)
        return True

    async def disconnect(self: UniFiAdapter) -> None:
        return None

    monkeypatch.setattr(UniFiAdapter, "connect", connect)
    monkeypatch.setattr(UniFiAdapter, "disconnect", disconnect)
    world.ctrl.controller_type = "unifi"
    await db_session.commit()
    return logins


async def _staged(db_session: Any, world: Any) -> int:
    return await db_session.scalar(
        select(func.count())
        .select_from(AdapterPendingChange)
        .where(AdapterPendingChange.controller_id == world.ctrl.id)
    )


async def test_events_of_a_controller_without_them_are_no_success(
    db_session: Any, world: Any, unifi: list[str]
) -> None:
    """E682: the base adapter's empty list was taken for a controller that had no events,
    so a sync that can never read one was a success every five minutes."""
    out = await RadiusProfileService(db_session).sync_auth_events(world.ctrl.id)

    assert out["success"] is False and "does not support" in out["error"], out
    assert out["synced"] == 0 and unifi == []


async def test_an_8021x_push_no_adapter_can_make_is_not_staged(
    db_session: Any, world: Any, unifi: list[str]
) -> None:
    """E682: it was staged, FreeSDN logged in to the controller for it, and only then the
    base adapter's placeholder refused it."""
    profile = RadiusServerProfile(
        organization_id=world.org.id,
        name="radius",
        host="192.0.2.70",
        port=1812,
        shared_secret_encrypted=encrypt_credential("not-a-secret"),
    )
    db_session.add(profile)
    await db_session.flush()
    config = Dot1xPortConfig(controller_id=world.ctrl.id, radius_profile_id=profile.id)
    db_session.add(config)
    await db_session.commit()

    out = await RadiusProfileService(db_session).push_dot1x_config(config.id)

    assert out == {"success": False, "error": "Controller does not support 802.1X config push"}
    assert config.push_status == "failed"
    assert unifi == [] and await _staged(db_session, world) == 0


async def test_a_roaming_change_no_adapter_can_make_is_not_staged(
    db_session: Any, world: Any, unifi: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    """E682: as the 802.1X push. The change is kept in FreeSDN, and the log says that it
    went no further, and why."""
    wifi = WifiNetwork(
        site_id=world.site.id, controller_id=world.ctrl.id, ssid="roam", external_id="ssid-7"
    )
    db_session.add(wifi)
    await db_session.commit()

    with caplog.at_level("WARNING", logger="app.services.roaming"):
        out = await RoamingAnalyticsService(db_session).push_roaming_config(
            wifi.id, {"minimum_rssi": -70}
        )

    assert out["minimum_rssi"] == -70
    assert str(wifi.id) in caplog.text and "cannot write it to a unifi controller" in caplog.text
    assert unifi == [] and await _staged(db_session, world) == 0
