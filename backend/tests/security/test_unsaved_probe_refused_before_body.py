# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A probe of an unsaved address is refused before its body is read (S3-6).

Each route that tests an address no saved record names refuses a caller whose site
grants only read (S3, ``assert_can_probe_unsaved``). The refusal was made in the
handler, and FastAPI validates the body before it calls the handler: the gateway,
NVR and channel-discovery bodies resolve their host in a validator, so a refused
caller still made the appliance look a name of its choosing up.
The guard is now a dependency (``require_unsaved_probe``), which FastAPI solves
before it reads the body or the query. Through the real routing, a refused caller
gets the 403 with no lookup and no validation error first.
"""

from __future__ import annotations

import socket
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, FastAPI
from httpx import ASGITransport, AsyncClient

_HOST = "s36-probe.example.test"
_PERMISSIONS = [
    "cameras.nvr",
    "controller:create",
    "discovery:run",
    "firewall.manage_rules",
    "voip.manage_phones",
    "vpn:read",
    "vpn:write",
]


def _read_only_caller() -> Any:
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    site = uuid4()
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role="site_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(
        user=user,
        permissions=list(_PERMISSIONS),
        accessible_site_ids={site},
        site_access_levels={site: "read"},
    )


def _probe_routes() -> tuple[FastAPI, dict[str, str]]:
    from app.api.v1.endpoints import controllers, discovery, vpn
    from app.modules.cameras import api as cameras_api
    from app.modules.firewall import gateway_api
    from app.modules.voip import api as voip_api

    probes = {
        gateway_api.test_gateway_connection,
        voip_api.test_phone_connection_adhoc,
        voip_api.test_pbx_connection,
        cameras_api.test_nvr_connection,
        cameras_api.discover_nvr_channels,
        cameras_api.scan_for_cameras,
        controllers.test_connection_precreation,
        controllers.probe_remote_sites,
        discovery.start_scan,
        discovery.fingerprint_device,
        vpn.check_connectivity,
        vpn.ping_tailscale_target,
        vpn.ping_netbird_target,
    }
    app = FastAPI()
    modules = (controllers, discovery, vpn, cameras_api, gateway_api, voip_api)
    routers = [r for m in modules for r in vars(m).values() if isinstance(r, APIRouter)]
    paths = {}
    for n, router in enumerate(routers):
        app.include_router(router, prefix=f"/r{n}")
        # FastAPI keeps an included router whole (0.141), so its routes are read here.
        for route in router.routes:
            if getattr(route, "endpoint", None) in probes and "POST" in route.methods:
                paths[route.endpoint.__name__] = f"/r{n}{route.path}"
    assert len(paths) == len(probes), sorted(paths)
    return app, paths


async def test_a_refused_probe_looks_nothing_up_and_reads_no_body(monkeypatch) -> None:
    from app.core.dependencies import get_current_active_user
    from app.core.site_access import UNSAVED_PROBE_READ_ONLY

    looked_up: list[object] = []

    def _record(host: object, *args: object, **kwargs: object) -> Any:
        looked_up.append(host)
        raise socket.gaierror("no lookups in this test")

    monkeypatch.setattr(socket, "getaddrinfo", _record)
    app, paths = _probe_routes()
    caller = _read_only_caller()
    app.dependency_overrides[get_current_active_user] = lambda: caller
    body = {
        "host": _HOST,
        "ip_address": _HOST,
        "target": _HOST,
        "targets": [_HOST],
        "port": 80,
        "username": "probe",
        "password": "probe",
    }
    answers = {}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        for name, path in sorted(paths.items()):
            reply = await client.post(path, params={"target": _HOST}, json=body)
            answers[name] = (reply.status_code, reply.json().get("detail"))

    assert answers == dict.fromkeys(paths, (403, UNSAVED_PROBE_READ_ONLY))
    assert looked_up == []


def _org_wide(role: str, permissions: list[str]) -> Any:
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=permissions)


async def test_a_reader_of_vpn_state_cannot_ping_an_address_of_its_choosing(monkeypatch) -> None:
    """S3-5 (b3 sweep): ``POST /vpn/connectivity`` took ``vpn:read``, so a viewer or an
    operator, not site-limited, had the appliance ping any address. It takes
    ``vpn:write``; a caller holding it is still answered."""
    from app.api.v1.endpoints import vpn
    from app.core.dependencies import get_current_active_user

    pinged: list[str] = []

    async def _ping(target: str) -> float:
        pinged.append(target)
        return 1.0

    class _Tailscale:
        async def check_connectivity(self, target: str) -> dict[str, Any]:
            return {"reachable": False, "device": None}

    monkeypatch.setattr(vpn, "icmp_ping", _ping)
    monkeypatch.setattr(
        vpn, "get_vpn_manager", lambda: type("M", (), {"tailscale": _Tailscale()})()
    )
    app, paths = _probe_routes()
    path = paths["check_connectivity"]
    answers = {}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        for role, permissions in (
            ("viewer", ["vpn:read"]),
            ("operator", ["vpn:read"]),
            ("org_admin", ["vpn:read", "vpn:write"]),
        ):
            caller = _org_wide(role, permissions)
            app.dependency_overrides[get_current_active_user] = lambda c=caller: c
            reply = await client.post(path, json={"target": "192.0.2.77"})
            answers[role] = reply.status_code

    assert answers == {"viewer": 403, "operator": 403, "org_admin": 200}
    assert pinged == ["192.0.2.77"]
