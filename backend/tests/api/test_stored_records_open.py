# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1081: sites, controllers, devices and ports are shown whatever is stored.

As for accounts and organizations (E1049): the replies had the limits of what is typed, so
one row of an import, a sync or an older version was a server error for the whole list, and
the row's own page did not open either.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints.switches import _port_to_out
from app.api.v1.endpoints.tasks import TaskProgressResponse
from app.core.security import create_access_token
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device, DevicePort
from app.modules.cameras import schemas as cameras
from tests.account_helpers import account, client_from, fresh_address, organization, use_session

SITES, CONTROLLERS = "/api/v1/sites/", "/api/v1/controllers/"
DEVICES = "/api/v1/devices/"


@pytest.fixture
async def org(db_session, monkeypatch: pytest.MonkeyPatch) -> Organization:
    use_session(db_session, monkeypatch)
    return await organization(db_session)


@pytest.fixture
async def admin(db_session, org) -> User:
    return await account(db_session, org, "org_admin")


async def _site(db_session, org: Organization, **fields: Any) -> Site:
    values = {"name": "Main", "slug": uuid4().hex, "is_active": True, "settings": {}, **fields}
    site = Site(id=uuid4(), organization_id=org.id, **values)
    db_session.add(site)
    await db_session.flush()
    return site


async def _call(user: User, method: str, path: str, body: Any = None) -> Any:
    token = create_access_token(subject=str(user.id), token_version=user.token_version)
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + token
        return await client.request(method, path, json=body)


async def _shown(admin: User, path: str, row: Any) -> list[dict[str, Any]]:
    """The row as the list and as its own page show it."""
    listed = await _call(admin, "GET", path)
    one = await _call(admin, "GET", path + str(row.id))
    assert [a.status_code for a in (listed, one)] == [200, 200], listed.text + one.text
    [item] = [item for item in listed.json()["items"] if item["id"] == str(row.id)]
    return [item, one.json()]


@pytest.mark.parametrize(
    "stored",
    [
        {"slug": "Main Office"},
        {"name": ""},
        {"address": "a" * 600},
        {"time_format": "24"},
        {"gateway_ip": "gw.corp.local"},
        {"subnets": [{"cidr": "169.254.0.0/16", "name": "", "vlan_id": 0, "description": ""}]},
    ],
    ids=lambda stored: next(iter(stored)),
)
async def test_a_site_opens(db_session, org, admin, stored: dict[str, Any]) -> None:
    site = await _site(db_session, org, **stored)
    for shown in await _shown(admin, SITES, site):
        assert {name: shown[name] for name in stored} == stored
    typed = {"name": "New", "slug": "new-site", **stored}
    refused = await _call(admin, "POST", SITES, typed)
    assert refused.status_code == 422, "what is typed is still checked"


async def test_what_is_no_subnet_is_left_out(db_session, org, admin) -> None:
    good = {"cidr": "192.0.2.0/24", "name": "Lab", "vlan_id": 5, "description": ""}
    site = await _site(db_session, org, subnets=["192.0.2.0/24", good, {"name": "no range"}])
    for shown in await _shown(admin, SITES, site):
        assert shown["subnets"] == [good]


@pytest.mark.parametrize(
    ("stored", "reads"),
    [
        ({"name": ""}, ""),
        ({"port": 0}, 0),
        ({"description": "d" * 2100}, "d" * 2100),
        ({"status": "gone"}, "unknown"),
        ({"controller_type": "generic"}, "generic"),
    ],
    ids=["name", "port", "description", "status", "controller_type"],
)
async def test_a_controller_opens(
    db_session, org, admin, stored: dict[str, Any], reads: Any
) -> None:
    site = await _site(db_session, org)
    values = {"name": "Lab", "controller_type": "omada", "host": "192.0.2.9", "port": 443}
    controller = Controller(id=uuid4(), site_id=site.id, **{**values, **stored})
    db_session.add(controller)
    await db_session.flush()
    [name] = stored
    for shown in await _shown(admin, CONTROLLERS, controller):
        assert shown[name] == reads


@pytest.mark.parametrize(
    ("stored", "reads"),
    [
        ({"name": ""}, ""),
        ({"mac_address": "001122334455"}, "001122334455"),
        ({"ip_address": "dhcp"}, "dhcp"),
        ({"status": ""}, "unknown"),
        ({"connection_type": "carrier pigeon"}, None),
    ],
    ids=["name", "mac_address", "ip_address", "status", "connection_type"],
)
async def test_a_device_opens(db_session, org, admin, stored: dict[str, Any], reads: Any) -> None:
    site = await _site(db_session, org)
    values = {"name": "Closet", "device_type": "switch", "status": "online", **stored}
    device = Device(id=uuid4(), site_id=site.id, **values)
    db_session.add(device)
    await db_session.flush()
    [name] = stored
    for shown in await _shown(admin, DEVICES, device):
        assert shown[name] == reads


def test_a_port_with_any_vlan_is_shown() -> None:
    """4095 is every VLAN on some switches. One such port took the switch's page away."""
    port = DevicePort(
        id=uuid4(),
        device_id=uuid4(),
        port_number=1,
        name="Port 1",
        vlan_id=4095,
        is_enabled=True,
        is_poe_enabled=False,
        port_metadata={"vlan_mode": "trunk"},
    )
    shown = _port_to_out(port)
    assert shown.vlan_config is not None and shown.vlan_config.native_vlan == 4095


@pytest.mark.parametrize(
    ("reply", "said"),
    [
        (cameras.HolidayListResponse, {"holidays": [{"start_month": 0, "end_day": 0}]}),
        (cameras.HolidayScheduleResponse, {"days": [{"id": -1}]}),
        (cameras.IntrusionDetectionResponse, {"rules": [{"time_threshold": 30}]}),
        (cameras.LineCrossingResponse, {"rules": [{"sensitivity": 101}]}),
        (cameras.FaceDetectionResponse, {"generation_speed": 0}),
        (cameras.PTZPatrolResponse, {"id": 1, "actions": [{"preset_id": 300}]}),
    ],
    ids=lambda value: getattr(value, "__name__", ""),
)
def test_what_a_camera_answers_is_shown(reply: Any, said: dict[str, Any]) -> None:
    """A recorder with an empty holiday (month 0) had no list of holidays."""
    shown = reply.model_validate(said).model_dump(exclude_unset=True)
    assert shown == said


def test_the_limits_of_a_camera_request_stay() -> None:
    for request, body in (
        (cameras.HolidayEntry, {"start_month": 0}),
        (cameras.ScheduleDayUpdate, {"id": -1}),
        (cameras.IntrusionDetectionRuleUpdate, {"time_threshold": 30}),
        (cameras.LineCrossingRuleUpdate, {"sensitivity": 101}),
        (cameras.PTZPatrolAction, {"preset_id": 300}),
    ):
        with pytest.raises(ValueError, match="1 validation error"):
            request.model_validate(body)


def test_a_task_past_its_end_is_shown() -> None:
    """The list of running tasks was gone when one counted further than its total."""
    task = {"task_id": "1", "task_name": "sync", "status": "progress", "progress": 104}
    assert TaskProgressResponse.model_validate(task).progress == 104
