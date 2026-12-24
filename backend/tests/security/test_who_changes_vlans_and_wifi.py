# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E659: an administrator changes a VLAN or a Wi-Fi network, an operator does not.

The core network routes ask for ``config:write``. The network module's routes for the same
change asked for ``device:update``, which an operator holds.
"""

from __future__ import annotations

import importlib
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.routing import APIRoute

from app.api.v1.endpoints import network
from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    CurrentUser,
    changes_nothing,
    get_current_active_user,
)
from app.db import get_session
from app.models.core import Site, User
from app.modules.network import api as module_api
from app.modules.network.models import Network, WifiNetwork
from tests.account_helpers import account, organization

APP_DIR = Path(__file__).resolve().parents[2] / "app"

_ADMINISTRATORS = ("super_admin", "org_admin", "site_admin")
_OTHERS = ("operator", "viewer", "guest")
#: The network module's own routes, by method and path.
_MODULE = {
    ("PUT", "/network/vlans/{vlan}"),
    ("PUT", "/network/wifi/{wifi}"),
    ("POST", "/network/wifi/{wifi}/enable"),
    ("POST", "/network/wifi/{wifi}/disable"),
}
#: The core routes, which had the rule already.
_CORE = {
    ("POST", "/network/vlans"),
    ("POST", "/network/vlans/distribute"),
    ("PATCH", "/network/vlans/{other}"),
    ("DELETE", "/network/vlans/{other}"),
    ("POST", "/network/vlans/{other}/manage"),
    ("POST", "/network/wifi"),
    ("PATCH", "/network/wifi/{other}"),
    ("DELETE", "/network/wifi/{other}"),
    ("POST", "/network/wifi/{other}/toggle"),
}


def _caller(user: User, role: str, scopes: list[str] | None = None) -> CurrentUser:
    user.role = role
    if scopes is not None:
        return CurrentUser(user, scopes, scoped=True)
    return CurrentUser(user, list(DEFAULT_ROLE_PERMISSIONS[role]))


@pytest.fixture
async def world(db_session: Any) -> Any:
    org = await organization(db_session)
    user = await account(db_session, org)
    site = Site(id=uuid4(), organization_id=org.id, name="Main", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    vlan = Network(site_id=site.id, name="lan", vlan_id=30)
    wifi = WifiNetwork(site_id=site.id, ssid="office", enabled=True)
    db_session.add_all([vlan, wifi])
    await db_session.flush()

    async def _session() -> Any:
        yield db_session

    app = FastAPI()
    app.include_router(network.router, prefix="/network")
    app.include_router(module_api.router, prefix="/network")
    app.dependency_overrides[get_session] = _session

    async def ask(caller: CurrentUser, routes: set[tuple[str, str]]) -> dict[Any, int]:
        app.dependency_overrides[get_current_active_user] = lambda: caller
        names = {"vlan": vlan.id, "wifi": wifi.id, "other": uuid4()}
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return {
                (method, path): (
                    await client.request(
                        method, path.format(**names), json=None if method == "DELETE" else {}
                    )
                ).status_code
                for method, path in sorted(routes)
            }

    return SimpleNamespace(user=user, vlan=vlan, wifi=wifi, ask=ask)


@pytest.mark.parametrize("role", _OTHERS)
async def test_no_other_role_changes_a_vlan_or_a_wifi_network(world: Any, role: str) -> None:
    routes = _MODULE | _CORE
    assert await world.ask(_caller(world.user, role), routes) == dict.fromkeys(routes, 403)


@pytest.mark.parametrize("role", _ADMINISTRATORS)
async def test_an_administrator_gets_past_the_right(world: Any, role: str) -> None:
    """The module's routes answer that they reach no device and name the one that does
    (501, E392); the core ones look for the record or read the body."""
    caller = _caller(world.user, role)
    assert await world.ask(caller, _MODULE) == dict.fromkeys(_MODULE, 501)
    core = await world.ask(caller, _CORE)
    assert set(core.values()) <= {404, 422}, core


async def test_an_operator_still_reads_them(world: Any) -> None:
    routes = {("GET", "/network/vlans"), ("GET", "/network/wifi")}
    answers = await world.ask(_caller(world.user, "operator"), routes)
    assert answers == dict.fromkeys(routes, 200)


async def test_an_api_key_needs_the_scope_of_the_core_routes(world: Any) -> None:
    """A key keeps to its scopes, whatever its owner's role."""
    device = _caller(world.user, "org_admin", ["device:update"])
    config = _caller(world.user, "org_admin", ["config:write"])
    assert await world.ask(device, _MODULE) == dict.fromkeys(_MODULE, 403)
    assert await world.ask(config, _MODULE) == dict.fromkeys(_MODULE, 501)


# ── every other route that names one ─────────────────────────────────────────

# ``distribut`` and ``template_api``: the gateway module sends VLANs, and sites their templates.
_NAMES_ONE = re.compile(
    r"vlan|wi_?fi|wlan|ssid|wireless|distribut|template_api", re.IGNORECASE
)


def _changing_routes() -> dict[str, APIRoute]:
    files = [
        *(APP_DIR / "api" / "v1" / "endpoints").glob("*.py"),
        *(APP_DIR / "modules").glob("*/*api.py"),
        *(APP_DIR / "modules").glob("*/api/*_api.py"),
    ]
    found: dict[str, APIRoute] = {}
    for file in sorted(files):
        name = ".".join(file.relative_to(APP_DIR.parent).with_suffix("").parts)
        for router in vars(importlib.import_module(name)).values():
            for route in router.routes if isinstance(router, APIRouter) else ():
                if not isinstance(route, APIRoute) or route.methods <= {"GET", "HEAD"}:
                    continue
                if any(d.call is changes_nothing for d in route.dependant.dependencies):
                    continue
                label = f"{file.stem}.{route.endpoint.__name__} {route.path}"
                if _NAMES_ONE.search(label):
                    found[label] = route
    return found


async def _refused(route: APIRoute, caller: CurrentUser) -> bool:
    for dependency in route.dependant.dependencies:
        if getattr(dependency.call, "__qualname__", "").startswith("require_"):
            try:
                await dependency.call(current_user=caller)
            except HTTPException as refusal:
                return refusal.status_code == 403
    return False


async def test_no_route_that_names_one_lets_an_operator_change_it() -> None:
    """The vendor, gateway, switch and access point routes ask for rights of their own;
    an operator holds none of those either."""
    operator = _caller(User(id=uuid4(), email="o@example.com", organization_id=uuid4()), "operator")
    routes = _changing_routes()
    let_in = [label for label, route in routes.items() if not await _refused(route, operator)]
    assert let_in == []
    # The search reached the vendors' routes, the gateway module's and the switches'.
    assert {label.split(".", 1)[0] for label in routes} >= {
        "adapter_omada_wifi",
        "adapter_unifi_wlans",
        "api",
        "canonical_api",
        "distribution_api",
        "network",
        "switches",
        "template_api",
    }
