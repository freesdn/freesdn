# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The /actions area and event subscriptions are retired in 27.01 (project decision D2).

/actions repeated routes that work elsewhere, reached only Omada and Hikvision, and
looked for camera rows the cameras module never writes; event subscriptions were saved
with a target URL nothing delivered to. Each route answers 410 Gone naming what to use,
still only to a signed-in caller with the permission it asked for; the routes are
removed in 27.02.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute

from app.api.v1.endpoints import (
    actions,
    alert_rules,
    devices,
    events,
    network,
    switches,
    webhooks,
)
from app.core import dependencies
from app.main import app
from app.modules.cameras import api as cameras

RETIRED = [
    # (method, path, handler, permission, the route to use)
    (
        "POST",
        "/api/v1/actions/poe/cycle",
        actions.cycle_poe_port,
        "device:action",
        "POST /api/v1/switches/{switch_id}/ports/{port_index}/poe/cycle",
    ),
    (
        "POST",
        "/api/v1/actions/wifi/ssid/toggle",
        actions.toggle_ssid,
        "controller:action",
        "POST /api/v1/network/wifi/{wifi_id}/toggle",
    ),
    (
        "POST",
        "/api/v1/actions/camera/snapshot",
        actions.get_camera_snapshot,
        "device:action",
        "GET /api/v1/cameras/{camera_id}/snapshot",
    ),
    (
        "GET",
        "/api/v1/actions/camera/{device_id}/rtsp",
        actions.get_camera_rtsp_url,
        "device:action",
        "GET /api/v1/cameras/{camera_id}/stream?protocol=rtsp",
    ),
    (
        "POST",
        "/api/v1/actions/reboot",
        actions.reboot_device,
        "device:admin",
        "POST /api/v1/devices/{device_id}/reboot?confirm=true",
    ),
    (
        "GET",
        "/api/v1/events/subscriptions",
        events.list_subscriptions,
        None,
        "/api/v1/alert-rules/rules",
    ),
    (
        "POST",
        "/api/v1/events/subscriptions",
        events.create_subscription,
        "events:subscribe",
        "/api/v1/alert-rules/rules",
    ),
    (
        "PATCH",
        "/api/v1/events/subscriptions/{subscription_id}",
        events.update_subscription,
        "events:subscribe",
        "/api/v1/alert-rules/rules",
    ),
    (
        "DELETE",
        "/api/v1/events/subscriptions/{subscription_id}",
        events.delete_subscription,
        "events:subscribe",
        "/api/v1/alert-rules/rules",
    ),
]


def _route(method: str, path: str) -> APIRoute:
    """The route in its module's router (app.routes holds lazy placeholders)."""
    module, prefix = (
        (actions, "/api/v1/actions")
        if path.startswith("/api/v1/actions")
        else (events, "/api/v1/events")
    )
    matches = [
        route
        for route in module.router.routes
        if isinstance(route, APIRoute)
        and route.path == path.removeprefix(prefix)
        and method in route.methods
    ]
    assert len(matches) == 1, f"{method} {path}: {len(matches)} routes"
    return matches[0]


def _permission(route: APIRoute) -> str | None:
    """The permission named by the route's require_permissions dependency, if any."""
    for dependency in route.dependant.dependencies:
        cells = getattr(dependency.call, "__closure__", None) or ()
        for cell in cells:
            value = cell.cell_contents
            if (
                isinstance(value, tuple | list)
                and value
                and all(isinstance(item, str) and ":" in item for item in value)
            ):
                return value[0]
    return None


@pytest.mark.parametrize(("method", "path", "handler", "permission", "instead"), RETIRED)
async def test_a_retired_route_answers_gone_and_names_what_to_use(
    method, path, handler, permission, instead
):
    route = _route(method, path)
    assert route.endpoint is handler
    assert route.deprecated is True
    assert _permission(route) == permission

    kwargs = {"current_user": object()}
    if "{device_id}" in path:
        kwargs["device_id"] = "owned-device"
    if "{subscription_id}" in path:
        kwargs["subscription_id"] = "00000000-0000-0000-0000-000000000000"
    with pytest.raises(HTTPException) as gone:
        await handler(**kwargs)
    assert gone.value.status_code == 410
    assert instead in gone.value.detail
    assert "27.02" in gone.value.detail
    if path.startswith("/api/v1/events/"):
        assert "/api/v1/webhooks/" in gone.value.detail


# Where each named route is mounted (module routers mount at /api/v1/<module id>).
MOUNTED = {
    "/api/v1/switches": switches.router,
    "/api/v1/network": network.router,
    "/api/v1/cameras": cameras.router,
    "/api/v1/devices": devices.router,
    "/api/v1/webhooks": webhooks.router,
    "/api/v1/alert-rules": alert_rules.router,
}


def _named_routes():
    named = {row[-1] for row in RETIRED} | {"GET /api/v1/webhooks/"}
    for text in sorted(named):
        method, _, path = text.partition(" ") if " " in text else ("GET", "", text)
        yield method, path.partition("?")[0]


@pytest.mark.parametrize(("method", "path"), list(_named_routes()))
def test_each_route_named_in_a_retirement_exists(method, path):
    prefix = next(p for p in MOUNTED if path == p + "/" or path.startswith(p + "/"))
    routes = [
        route
        for route in MOUNTED[prefix].routes
        if isinstance(route, APIRoute)
        and route.path == path.removeprefix(prefix)
        and method in route.methods
    ]
    assert len(routes) == 1, f"{method} {path} is not a route"


class _Caller:
    """A signed-in caller who holds every permission, or none."""

    def __init__(self, allowed: bool):
        self.allowed = allowed
        self.user = SimpleNamespace(id=uuid4(), email="owned-caller@example.test")
        self.role = "operator"
        self.organization_id = uuid4()

    def has_permission(self, _permission: str) -> bool:
        return self.allowed

    def has_all_permissions(self, _permissions: list[str]) -> bool:
        return self.allowed


async def _call_as(caller, method, path):
    concrete = path.replace("{device_id}", "owned-device").replace(
        "{subscription_id}", "not-a-uuid"
    )
    app.dependency_overrides[dependencies.get_current_active_user] = lambda: caller
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
            cookies={"freesdn_csrf": "owned-token"},
        ) as client:
            return await client.request(
                method, concrete, json={}, headers={"X-CSRF-Token": "owned-token"}
            )
    finally:
        app.dependency_overrides.pop(dependencies.get_current_active_user, None)


@pytest.mark.parametrize(("method", "path", "handler", "permission", "instead"), RETIRED)
async def test_a_caller_with_the_permission_gets_410_over_http(
    method, path, handler, permission, instead
):
    reply = await _call_as(_Caller(allowed=True), method, path)
    assert reply.status_code == 410, reply.text
    assert instead in reply.text and "27.02" in reply.text


@pytest.mark.parametrize(
    ("method", "path", "handler", "permission", "instead"),
    [row for row in RETIRED if row[3] is not None],
)
async def test_a_caller_without_the_permission_is_refused_first(
    method, path, handler, permission, instead
):
    reply = await _call_as(_Caller(allowed=False), method, path)
    assert reply.status_code == 403, reply.text
    assert "27.02" not in reply.text


@pytest.mark.parametrize(("method", "path", "handler", "permission", "instead"), RETIRED)
async def test_a_retired_route_still_needs_a_signed_in_caller(
    method, path, handler, permission, instead
):
    concrete = path.replace("{device_id}", "owned-device").replace(
        "{subscription_id}", "00000000-0000-0000-0000-000000000000"
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        reply = await client.request(method, concrete, json={})
    # refused before the handler: no session (401), or no CSRF token on a write (403)
    assert reply.status_code in (401, 403), reply.text


def test_the_schema_marks_them_deprecated():
    schema = app.openapi()
    for method, path, *_ in RETIRED:
        operation = schema["paths"][path][method.lower()]
        assert operation.get("deprecated") is True, f"{method} {path}"
        assert "410" in operation["responses"]
        assert "200" not in operation["responses"], f"{method} {path} still documents a 200"
