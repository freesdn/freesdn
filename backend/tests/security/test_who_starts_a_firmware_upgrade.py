# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E660: an organization administrator starts firmware upgrades, a site administrator does not.

The role table kept ``firmware:upgrade`` from organization administrators, so the device,
gateway, access point and bulk routes refused them, while the firmware page's own routes
went by the role and let the same account start the same upgrade. The staged firmware
updates of an OPNsense or a MikroTik asked for the vendor's ordinary right, which a site
administrator holds. One right decides now, on every route.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1 import api_router
from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    CurrentUser,
    get_current_active_user,
    get_current_user,
)
from app.db import get_session
from app.models.api_keys import APIKey, generate_api_key
from app.models.core import Controller, Site
from app.models.staging import AdapterPendingChange
from app.modules.firewall.gateway_api import router as gateway_router
from tests.account_helpers import account, client_from, fresh_address, organization, use_session

_V1 = "/api/v1"
_STAGE = {"payload": {}}
_BULK = {
    "operation": "firmware_update",
    "target": {"scope": "device_list", "device_ids": []},
}

#: The firmware page's routes, which went by the role.
_PAGE: dict[str, tuple[str, str, Any]] = {
    "start": ("POST", f"{_V1}/firmware/jobs", {}),
    "retry": ("POST", f"{_V1}/firmware/jobs/{{x}}/retry", None),
    "cancel": ("POST", f"{_V1}/firmware/jobs/{{x}}/cancel", None),
    "roll back": ("POST", f"{_V1}/firmware/devices/{{x}}/rollback", {}),
    "make a schedule": ("POST", f"{_V1}/firmware/schedules", {}),
    "change a schedule": ("PUT", f"{_V1}/firmware/schedules/{{x}}", {}),
    "delete a schedule": ("DELETE", f"{_V1}/firmware/schedules/{{x}}", None),
    "turn a schedule on": ("POST", f"{_V1}/firmware/schedules/{{x}}/toggle", None),
    "run a schedule": ("POST", f"{_V1}/firmware/schedules/{{x}}/run-now", None),
}
#: The routes that asked for the right, which only a super administrator held.
_DEVICES: dict[str, tuple[str, str, Any]] = {
    "a device": ("POST", f"{_V1}/devices/{{x}}/upgrade", None),
    "devices": ("POST", f"{_V1}/devices/batch/upgrade", {}),
    "a controller's devices": ("POST", f"{_V1}/controllers/{{x}}/batch/firmware-upgrade", {}),
    "an access point": ("POST", f"{_V1}/access-points/{{x}}/upgrade", None),
    "a gateway": ("POST", "/gateways/{x}/firmware/update", None),
    "a bulk job": ("POST", f"{_V1}/enterprise/bulk-operations", _BULK),
    "an Omada change": (
        "POST",
        f"{_V1}/gateway-firmware/{{x}}/sites/{{x}}/changes/firmware.upgrade?operation=create",
        _STAGE,
    ),
    "a UniFi change": (
        "POST",
        f"{_V1}/gateway-unifi-devices/{{x}}/changes/unifi.devices.upgrade?operation=create",
        _STAGE,
    ),
}
#: The staged changes a site administrator could make and apply.
_VENDOR: dict[str, tuple[str, str, Any]] = {
    feature: ("POST", f"{_V1}/{prefix}/{{x}}/changes/{feature}?operation=create", _STAGE)
    for prefix, feature in (
        ("gateway-opnsense-system", "opnsense.system.firmware_update"),
        ("gateway-mikrotik-system", "mikrotik.system.firmware.install"),
        ("gateway-mikrotik-system", "mikrotik.system.firmware.download"),
    )
}
_ALL = {**_PAGE, **_DEVICES, **_VENDOR}


@pytest.fixture
async def world(db_session: AsyncSession) -> Any:
    org = await organization(db_session)
    user = await account(db_session, org)

    async def _session() -> Any:
        yield db_session

    app = FastAPI()
    app.include_router(api_router, prefix=_V1)
    app.include_router(gateway_router)
    app.dependency_overrides[get_session] = _session

    def caller(role: str) -> CurrentUser:
        user.role = role
        return CurrentUser(user, list(DEFAULT_ROLE_PERMISSIONS[role]))

    async def send(
        principal: CurrentUser, routes: dict[str, tuple[str, str, Any]]
    ) -> dict[str, httpx.Response]:
        app.dependency_overrides[get_current_active_user] = lambda: principal
        app.dependency_overrides[get_current_user] = lambda: principal
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return {
                name: await client.request(method, path.format(x=uuid4()), json=body)
                for name, (method, path, body) in routes.items()
            }

    async def ask(
        principal: CurrentUser, routes: dict[str, tuple[str, str, Any]]
    ) -> dict[str, int]:
        return {name: r.status_code for name, r in (await send(principal, routes)).items()}

    return SimpleNamespace(db=db_session, org=org, caller=caller, send=send, ask=ask)


@pytest.mark.parametrize("role", ["super_admin", "org_admin"])
async def test_an_organization_administrator_gets_past_the_right(world: Any, role: str) -> None:
    """Past it, a route asks for the confirmation, reads the body or looks for the record."""
    answers = await world.ask(world.caller(role), _ALL)
    assert {name: code for name, code in answers.items() if code not in (400, 404, 409, 422)} == {}


@pytest.mark.parametrize("role", ["site_admin", "operator", "viewer", "guest"])
async def test_no_other_role_starts_an_upgrade(world: Any, role: str) -> None:
    assert await world.ask(world.caller(role), _ALL) == dict.fromkeys(_ALL, 403)


@pytest.mark.parametrize("step", ["apply", "discard"])
async def test_a_site_administrator_does_not_settle_a_staged_update(world: Any, step: str) -> None:
    """One staged before this rule, or by somebody else, is not theirs to apply either."""
    site = Site(id=uuid4(), organization_id=world.org.id, name="Main", slug=uuid4().hex)
    world.db.add(site)
    await world.db.flush()
    firewall = Controller(
        id=uuid4(),
        site_id=site.id,
        name="fw",
        controller_type="opnsense",
        host="192.0.2.9",
        port=443,
    )
    world.db.add(firewall)
    await world.db.flush()
    change = AdapterPendingChange(
        id=uuid4(),
        organization_id=world.org.id,
        controller_id=firewall.id,
        feature="opnsense.system.firmware_update",
        operation="create",
        payload={},
        status="pending",
    )
    world.db.add(change)
    await world.db.flush()
    path = f"{_V1}/gateway-vpn/changes/{change.id}/{step}"

    answer = (await world.send(world.caller("site_admin"), {step: ("POST", path, {})}))[step]

    assert answer.status_code == 403 and "requires firmware:upgrade" in answer.text, answer.text
    assert change.status == "pending"


@pytest.mark.parametrize(
    ("role", "scopes", "status"),
    [
        ("org_admin", [], 404),
        ("org_admin", ["firmware:upgrade"], 404),
        ("org_admin", ["firmware:read", "device:*"], 403),
        ("site_admin", ["firmware:upgrade"], 403),
        ("site_admin", [], 403),
    ],
)
async def test_an_api_key_starts_one_with_the_scope_and_an_owner_who_may(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    scopes: list[str],
    status: int,
) -> None:
    """The firmware page's routes refused every key with scopes. A key holds a scope only
    while its owner's role does, one made before this rule too."""
    use_session(db_session, monkeypatch)
    owner = await account(db_session, await organization(db_session), role)
    key, prefix, key_hash = generate_api_key()
    db_session.add(
        APIKey(user_id=owner.id, name="k", key_prefix=prefix, key_hash=key_hash, scopes=scopes)
    )
    await db_session.flush()

    async with client_from(fresh_address()) as client:
        answer = await client.post(
            f"{_V1}/firmware/jobs/{uuid4()}/retry", headers={"X-API-Key": key}
        )

    assert answer.status_code == status, answer.text
