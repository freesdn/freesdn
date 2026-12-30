# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Null in an edit, for a value the row always has, is refused with a sentence.

E1686: the fields of an edit are optional, and null went to the database for them: an error
500, or for a JSON column a stored null, after which every read of the row failed.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import JSON, select, update

from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import Site
from app.models.enterprise import ConfigTemplate, DeviceGroup, SiteGroup
from app.models.integrations import Integration
from app.models.notification import NotificationProviderRecord
from app.models.oauth2 import OAuth2App
from app.models.radius import RadiusServerProfile
from app.models.vpn import VPNConnectionRecord
from app.models.webhooks import Webhook
from app.models.ztp import AutoAdoptionRule, ProvisioningProfile
from app.modules.cameras import api as cameras_api
from app.modules.cameras.models import NVR, Camera, CameraAccessGrant
from app.modules.collector.models import ApplicationClassificationRule
from app.modules.firewall import api as firewall_api
from app.modules.firewall.models import FirewallDevice, NATRule, VPNTunnel
from app.modules.network.models import PortProfile
from app.modules.voip import api as voip_api
from app.modules.voip.models import Phone
from tests.account_helpers import account, organization, signed_in, use_session

#: route -> (method, the fields that always have a value, one that may be empty)
CORE: dict[str, tuple[str, list[str], str | None]] = {
    "/enterprise/site-groups": ("PATCH", ["name"], "description"),
    "/enterprise/device-groups": (
        "PATCH",
        ["name", "match_rules", "is_active", "site_id"],
        "description",
    ),
    "/enterprise/templates": (
        "PATCH",
        ["name", "scope", "config", "priority", "is_active"],
        "description",
    ),
    "/ztp/rules": ("PUT", ["name", "priority", "enabled", "auto_firmware_update"], "description"),
    "/ztp/profiles": (
        "PUT",
        ["name", "device_type", "config_payload", "auto_firmware_update", "is_default"],
        "description",
    ),
    "/radius/profiles": (
        "PUT",
        [
            "name",
            "host",
            "port",
            "shared_secret",
            "auth_protocol",
            "timeout_seconds",
            "retry_count",
            "accounting_enabled",
            "accounting_port",
        ],
        None,
    ),
    "/dpi/rules": ("PUT", ["name", "app_category", "priority", "enabled"], "protocol"),
    "/oauth2/apps": ("PUT", ["name", "redirect_uris", "scopes"], "description"),
    "/integrations": (
        "PATCH",
        ["name", "event_subscriptions", "config", "verify_ssl"],
        "description",
    ),
    "/notifications/providers": (
        "PUT",
        [
            "name",
            "config",
            "is_enabled",
            "is_default",
            "rate_limit_per_hour",
            "rate_limit_per_day",
        ],
        None,
    ),
    "/organizations": ("PATCH", ["name"], "description"),
    "/sites": (
        "PATCH",
        ["name", "timezone", "time_format", "date_format", "settings", "is_active", "subnets"],
        "description",
    ),
    "/switches/profiles": ("PUT", ["name", "profile_type"], "description"),
    "/vpn/connections": ("PUT", ["name"], "endpoint"),
    "/webhooks": ("PATCH", ["name", "url", "event_types", "enabled"], "description"),
}
MODULES: dict[str, tuple[str, list[str], str | None]] = {
    "/cameras": (
        "PATCH",
        ["name", "ip_address", "port", "camera_type", "has_ptz", "has_audio"],
        None,
    ),
    "/cameras/nvrs": ("PATCH", ["name", "ip_address", "port", "channel_count"], None),
    "/cameras/access/grants": (
        "PATCH",
        ["access_level", "can_live", "can_playback", "can_ptz", "can_export", "can_configure"],
        None,
    ),
    "/firewall/nat": ("PATCH", ["name", "nat_type", "protocol", "is_enabled"], "description"),
    "/firewall/vpn": (
        "PATCH",
        [
            "name",
            "vpn_type",
            "local_subnets",
            "remote_subnets",
            "auth_type",
            "status",
            "is_enabled",
            "settings",
        ],
        "description",
    ),
    "/voip/phones": ("PATCH", ["name", "status", "tags"], "description"),
}
PERMISSIONS = [
    "cameras.manage",
    "cameras.nvr",
    "cameras.access",
    "cameras.view",
    "firewall.view",
    "firewall.manage_nat",
    "firewall.manage_vpn",
    "voip.view",
    "voip.manage_phones",
]


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    admin = await account(db_session, org, "org_admin")
    site = Site(
        id=uuid4(), organization_id=org.id, name="HQ", slug=uuid4().hex, description="Text"
    )
    db_session.add(site)
    await db_session.commit()
    return SimpleNamespace(db=db_session, org=org, admin=admin, site=site)


async def _row(w: Any, route: str) -> Any:
    """A stored row for the route, with a value in the field that may be empty."""
    org, site = {"organization_id": w.org.id}, {"site_id": w.site.id}
    text = {"name": "Probe", "description": "Text"}

    async def add(row: Any) -> Any:
        w.db.add(row)
        await w.db.flush()
        return row

    if route == "/organizations":
        w.org.description = "Text"
        return w.org
    if route == "/sites":
        return w.site
    if route == "/integrations":
        hook = await add(Webhook(**org, name="Probe", url="https://192.0.2.9/in", event_types=[]))
        row = Integration(**org, **text, integration_type="n8n", webhook_id=hook.id)
    elif route.startswith("/firewall/"):
        device = await add(FirewallDevice(**site, name="fw", ip_address="192.0.2.1"))
        if route.endswith("/nat"):
            row = NATRule(device_id=device.id, **text, nat_type="source")
        else:
            row = VPNTunnel(device_id=device.id, **text, vpn_type="ipsec")
    elif route == "/cameras/access/grants":
        camera = await add(Camera(**org, **site, name="cam", ip_address="192.0.2.21"))
        viewer = await account(w.db, w.org, "viewer")
        row = CameraAccessGrant(
            **org, user_id=viewer.id, camera_id=camera.id, access_level="viewer"
        )
    else:
        address = {"ip_address": "192.0.2.20"}
        row = {
            "/enterprise/site-groups": lambda: SiteGroup(**org, **text),
            "/enterprise/device-groups": lambda: DeviceGroup(**org, **site, **text),
            "/enterprise/templates": lambda: ConfigTemplate(**org, **text, scope="global"),
            "/ztp/rules": lambda: AutoAdoptionRule(**org, **text),
            "/ztp/profiles": lambda: ProvisioningProfile(**org, **text, device_type="switch"),
            "/radius/profiles": lambda: RadiusServerProfile(
                **org, name="Probe", host="192.0.2.5", shared_secret_encrypted="x"
            ),
            "/dpi/rules": lambda: ApplicationClassificationRule(
                **org, name="Probe", app_category="web", protocol=6, port=443
            ),
            "/oauth2/apps": lambda: OAuth2App(
                **org,
                **text,
                user_id=w.admin.id,
                client_id=uuid4().hex,
                client_secret_hash="x",
                client_secret_prefix="x",
            ),
            "/notifications/providers": lambda: NotificationProviderRecord(
                **org, name="Probe", provider_type="smtp", channel="email", config={}
            ),
            "/switches/profiles": lambda: PortProfile(**site, **text),
            "/webhooks": lambda: Webhook(
                **org, **text, url="https://192.0.2.9/in", event_types=["device.offline"]
            ),
            "/vpn/connections": lambda: VPNConnectionRecord(
                **org, name="Probe", vpn_type="wireguard", endpoint="192.0.2.30"
            ),
            "/cameras": lambda: Camera(**org, **site, name="cam", **address),
            "/cameras/nvrs": lambda: NVR(**org, **site, name="nvr", **address),
            "/voip/phones": lambda: Phone(**site, **text),
        }[route]()
    return await add(row)


@contextmanager
def _modules(w: Any) -> Iterator[httpx.AsyncClient]:
    """The routes of the modules, which the app gets only at its start."""

    async def _session() -> Any:
        yield w.db

    small = FastAPI()
    for prefix, routers in {
        "/cameras": [cameras_api.nvr_router, cameras_api.access_router, cameras_api.router],
        "/firewall": [firewall_api.router],
        "/voip": [voip_api.phones_router],
    }.items():
        for router in routers:
            small.include_router(router, prefix="/api/v1" + prefix)
    principal = CurrentUser(w.admin, permissions=PERMISSIONS)
    small.dependency_overrides[get_session] = _session
    small.dependency_overrides[get_current_active_user] = lambda: principal
    transport = httpx.ASGITransport(app=small, raise_app_exceptions=False)
    yield httpx.AsyncClient(transport=transport, base_url="http://test")


async def _check(w: Any, client: Any, route: str, case: tuple[str, list[str], str | None]) -> None:
    method, required, empty = case
    row = await _row(w, route)
    await w.db.commit()
    key, model = row.id, type(row)
    answers = {
        field: await client.request(method, f"/api/v1{route}/{key}", json={field: None})
        for field in required
    }
    assert {field: a.status_code for field, a in answers.items()} == dict.fromkeys(required, 422)
    for field, answer in answers.items():
        assert "cannot be null" in answer.text and field in answer.text
    if empty is not None:
        cleared = await client.request(method, f"/api/v1{route}/{key}", json={empty: None})
        assert cleared.status_code == 200, cleared.text
        stored = select(getattr(model, empty)).where(model.id == key)
        assert await w.db.scalar(stored) is None


@pytest.mark.parametrize("route", CORE)
async def test_null_for_a_required_value_is_refused(w: Any, route: str) -> None:
    """E1686: and one for a value that may be empty goes on emptying it."""
    async with signed_in(w.admin) as client:
        await _check(w, client, route, CORE[route])


@pytest.mark.parametrize("route", MODULES)
async def test_the_modules_refuse_it_too(w: Any, route: str) -> None:
    """E1686."""
    with _modules(w) as client:
        await _check(w, client, route, MODULES[route])


@pytest.mark.parametrize(
    ("route", "field", "shown"),
    [
        ("/enterprise/device-groups", "match_rules", {}),
        ("/oauth2/apps", "redirect_uris", []),
        ("/oauth2/apps", "scopes", []),
        ("/notifications/providers", "config_summary", {}),
        ("/sites", "settings", {}),
    ],
)
async def test_a_null_stored_before_is_still_shown(
    w: Any, route: str, field: str, shown: Any
) -> None:
    """E1686: such an edit stored the null and answered 500, and so did every list since."""
    row = await _row(w, route)
    await w.db.commit()
    key, model = row.id, type(row)
    column = "config" if field == "config_summary" else field
    await w.db.execute(update(model).where(model.id == key).values({column: JSON.NULL}))
    await w.db.commit()
    w.db.expunge(row)
    slash = "/" if route == "/sites" else ""
    async with signed_in(w.admin) as client:
        answer = await client.get(f"/api/v1{route}{slash}")
    assert answer.status_code == 200, answer.text
    body = answer.json()
    rows = body if isinstance(body, list) else next(v for v in body.values() if type(v) is list)
    (found,) = [entry for entry in rows if entry["id"] == str(key)]
    assert found[field] == shown


async def test_a_null_a_tunnel_stored_is_still_shown(w: Any) -> None:
    """E1686."""
    route = "/firewall/vpn"
    fields: dict[str, Any] = {"local_subnets": [], "remote_subnets": [], "settings": {}}
    row = await _row(w, route)
    await w.db.commit()
    key, model = row.id, type(row)
    nulls = dict.fromkeys(fields, JSON.NULL)
    await w.db.execute(update(model).where(model.id == key).values(nulls))
    await w.db.commit()
    w.db.expunge(row)
    with _modules(w) as client:
        answer = await client.get(f"/api/v1{route}/{key}")
    assert answer.status_code == 200, answer.text
    assert {name: answer.json()[name] for name in fields} == fields
