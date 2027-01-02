# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
BodySizeLimitMiddleware: the global cap must not swallow the upload routes.

Background
----------
The middleware caps every request body at 1 MB, and its Content-Length
pre-check returns 413 before any handler runs. It had no path allow-list, so it
silently won over every upload route in the product:

    1 MB    global middleware          <- won
   50 MB    /backups/import
  200 MB    /setup/restore
    4 GB    Proxmox ISO upload

The worst consequence was `/setup/restore`, the first-install .fsdnvault
rebuild: it 413'd on any vault over 1 MB, at exactly the moment an operator has
lost their instance. The middleware docstring explains how it happened -- "1 MB
is generous for any single Omada config op" -- it was sized for JSON control
writes, and the upload routes were added behind it later.

These tests pin both halves: the cap still protects the control plane, and the
upload routes are allowed through to enforce their own precise limits.

The allow-list was one of prefixes, for every method, and any other route under them took
4 GB from anybody (E1913). It is one of whole calls now, and the last part of this file
walks all routes of the application to keep it so.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.params import Form
from fastapi.testclient import TestClient

from app.core import middleware
from app.core.known_caller import BEFORE_SIGN_IN
from app.core.metrics_routing import _metadata_routes
from app.core.middleware import BodySizeLimitMiddleware
from app.modules.hypervisor import api as hypervisor_api

_CAP = 1_048_576


@pytest.fixture
def client() -> TestClient:
    """An app carrying only the middleware under test, echoing the byte count."""
    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=_CAP)

    @app.post("/{full_path:path}")
    async def _echo(full_path: str, request: Request) -> dict:
        body = await request.body()
        return {"received": len(body)}

    return TestClient(app)


def _body(n: int) -> bytes:
    return b"x" * n


def test_control_plane_route_still_capped(client: TestClient) -> None:
    """The DoS backstop must survive: an oversize stage payload is still 413."""
    resp = client.post("/api/v1/changes/omada", content=_body(_CAP + 1))
    assert resp.status_code == 413, "the global cap must still protect control-plane writes"


def test_control_plane_route_accepts_under_cap(client: TestClient) -> None:
    resp = client.post("/api/v1/changes/omada", content=_body(2048))
    assert resp.status_code == 200
    assert resp.json()["received"] == 2048


_AN_ID = "0b7e3c52-5a0f-4a3e-9d8e-0d6c5f1a2b3c"
_PVE = f"/api/v1/hypervisor/controllers/{_AN_ID}/nodes/pve1"
_LARGE = {
    "/api/v1/setup/restore": 201,
    "/api/v1/firmware/upload": 501,
    "/api/v1/backups/import": 51,
    "/api/v1/data/imports": 51,
    "/api/v1/data/imports/validate": 51,
    "/api/v1/plugins/install": 51,
    "/api/v1/plugins/acme-plugin/upgrade": 51,
    f"{_PVE}/storage/local/upload": 4097,
    f"{_PVE}/qemu/100/agent/file-write": 7,
    f"/api/v1/agents/release-operations/{_AN_ID}/upload": 501,
}


@pytest.mark.parametrize("path", _LARGE)
def test_upload_routes_accept_bodies_over_the_global_cap(client: TestClient, path: str) -> None:
    """
    Each upload route must get past the 1 MB global cap.

    This is the regression that mattered: before the allow-list every one of
    these returned 413 at 1 MB + 1 byte, regardless of the handler's own limit.
    """
    size = _CAP + 4096
    for spelled in (path, path + "/"):
        resp = client.post(spelled, content=_body(size))
        assert resp.status_code == 200, f"{path} was rejected by the global cap"
        assert resp.json()["received"] == size


@pytest.mark.parametrize("path", _LARGE)
def test_upload_routes_are_still_bounded(client: TestClient, path: str) -> None:
    """Raised ceiling, not removed: each has what its file may have, and room for the form."""
    over = str(_LARGE[path] * 1024**2 + 1)
    resp = client.post(path, headers={"content-length": over}, content=b"")
    assert resp.status_code == 413
    assert middleware._largest_body("POST", path, _CAP) > (_LARGE[path] - 1) * 1024**2


_ISO_PATH = f"{_PVE}/storage/local/upload"


def test_a_4_gib_iso_with_its_form_fields_is_not_refused(client: TestClient) -> None:
    """Release gate 20: the UI takes a 4 GiB ISO; its body is that plus the form's framing,
    and the 4 GiB ceiling of the large-body routes refused it."""
    resp = client.post(_ISO_PATH, headers={"content-length": str(4 * 1024**3 + 4096)}, content=b"")
    assert resp.status_code != 413


def test_the_iso_upload_is_still_bounded(client: TestClient) -> None:
    resp = client.post(
        _ISO_PATH, headers={"content-length": str(4 * 1024**3 + 1024**2 + 1)}, content=b""
    )
    assert resp.status_code == 413


# --- nothing else gets more, however its address is written (E1913) ---


async def _sent(app: Any, method: str, path: str, size: int) -> tuple[int, int]:
    """The status, and how many bytes were taken in. The path goes in as it is written: a
    client library would clean it."""
    taken, status = 0, 0

    async def receive() -> dict[str, Any]:
        nonlocal taken
        taken += 65536
        return {"type": "http.request", "body": b"0" * 65536, "more_body": taken < size}

    async def send(message: Any) -> None:
        nonlocal status
        status = message.get("status", status)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [(b"host", b"test"), (b"content-type", b"application/json")],
        "client": ("192.0.2.1", 1),
        "server": ("test", 80),
    }
    await app(scope, receive, send)
    return status, taken


@pytest.mark.parametrize(
    "path",
    [
        f"{_PVE}/storage/x/content/../upload",
        f"{_PVE}/storage/x/content/a//../../upload",
        f"{_PVE}/storage/x/content/" + "../" * 8 + f"agents/release-operations/{_AN_ID}/upload",
        f"{_PVE}/storage/x/content/" + "../" * 8 + "setup/restore",
        f"{_PVE}/storage/x/content/iso/upload",
    ],
)
async def test_a_stranger_cannot_have_a_large_body_held(path: str) -> None:
    """The web server takes such an address for an upload and lets 4 GB through. It hands on
    what was written, and that is the route that deletes a volume: its JSON body is read
    before anybody asks who sends it."""
    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=_CAP)
    app.include_router(hypervisor_api.router, prefix="/api/v1/hypervisor")
    app.dependency_overrides[hypervisor_api.get_db] = lambda: None

    status, taken = await _sent(app, "DELETE", path, 8 * _CAP)

    assert (status, taken <= BEFORE_SIGN_IN + 65536) == (401, True), (status, taken)


@pytest.fixture(scope="module")
async def all_routes() -> list[Any]:
    """Every route the API serves, those of the modules too (they come at its start)."""
    from app.main import app
    from app.modules.loader import ModuleLoader

    loader, modules = ModuleLoader(), FastAPI()
    assert loader.discover_modules()
    await loader.load_all_modules()
    loader.register_routes(modules, prefix="/api/v1")
    of_the_api = [*_metadata_routes(app.routes), *_metadata_routes(modules.routes)]
    routes = [route for route in of_the_api if hasattr(route, "body_field")]
    assert len(routes) > 1_500
    return routes


def test_only_the_uploads_get_more_than_a_control_plane_write(all_routes: list[Any]) -> None:
    larger, read_unasked = set(), set()
    for route in all_routes:
        for value in ("x", _AN_ID, "../upload", "x/../upload", "iso/upload"):
            if "/" in value and ":path}" not in route.path:
                continue  # any other parameter ends at a slash
            path = re.sub(r"\{[^}]+\}", value, route.path)
            for method in route.methods:
                if middleware._largest_body(method, path, _CAP) > _CAP:
                    larger.add(f"{method} {route.path}")
                    if route.body_field:
                        read_unasked.add(route.path)
    pve = "/api/v1/hypervisor/controllers/{controller_id}/nodes/{node}"
    assert larger == {
        "POST /api/v1/setup/restore",
        "POST /api/v1/firmware/upload",
        "POST /api/v1/backups/import",
        "POST /api/v1/data/imports",
        "POST /api/v1/data/imports/validate",
        "POST /api/v1/plugins/install",
        "POST /api/v1/plugins/{plugin_id}/upgrade",
        f"POST {pve}/storage/{{storage}}/upload",
        f"POST {pve}/qemu/{{vmid}}/agent/file-write",
        "POST /api/v1/agents/release-operations/{operation_id}/upload",
    }
    # FastAPI reads such a body before any dependency runs, whoever sends it (E1925).
    assert read_unasked == set()


def test_no_route_has_its_form_read_before_it_knows_who_sends_it(all_routes: list[Any]) -> None:
    """A ``File`` or ``Form`` parameter has FastAPI parse the form before any dependency runs.
    Only a sign-in may: its form is a few fields, under the general limit. Everything else
    takes ``app.core.upload_form.uploaded``."""
    forms = {
        route.path
        for route in all_routes
        if route.body_field and isinstance(route.body_field.field_info, Form)
    }
    assert forms == {"/api/v1/auth/token", "/api/v1/oauth2/token", "/api/v1/oauth2/revoke"}
