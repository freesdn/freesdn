# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Access Control ships as a non-enableable preview.

The module exposes a data model and CRUD surface but has no shipping
door-controller adapter yet, so it is surfaced as "coming soon": the
manifest carries the ``coming_soon`` flag and the enablement service
refuses to turn it on for an organization.
"""

from __future__ import annotations

import inspect
import uuid
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from app.modules.access_control.module import AccessControlModule
from app.modules.enablement import (
    ModuleDisabledError,
    ModulePreviewError,
    module_enabled_dependency,
)
from app.modules.service import ModuleService


def test_access_control_manifest_is_coming_soon() -> None:
    manifest = AccessControlModule.get_manifest()
    assert manifest.coming_soon is True
    # The flag must survive serialization so the admin UI can render the
    # non-enableable "Coming soon" treatment.
    assert manifest.to_dict()["coming_soon"] is True


def test_manifest_coming_soon_defaults_false() -> None:
    from app.modules.manifest import ModuleManifest

    manifest = ModuleManifest(id="demo", name="Demo", version="1.0.0", description="x")
    assert manifest.coming_soon is False
    assert manifest.to_dict()["coming_soon"] is False


async def test_enable_module_refuses_coming_soon() -> None:
    """The enablement guard rejects preview modules before any DB access."""
    fake_module = SimpleNamespace(manifest=SimpleNamespace(coming_soon=True))
    fake_registry = SimpleNamespace(get_module=lambda _mid: fake_module)
    # db is intentionally None: the guard raises before it is touched.
    service = ModuleService(db=None, registry=fake_registry)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="preview"):
        await service.enable_module(uuid.uuid4(), "access_control")


async def test_a_preview_modules_gate_refuses_every_caller_first() -> None:
    refuse = module_enabled_dependency("access_control", preview=True)

    # The mount ratchet in test_module_enablement_gate.py knows the gate by name.
    assert refuse.__name__ == "require_access_control_enabled"
    # No parameters: no session is opened and no caller resolved before it refuses.
    assert not inspect.signature(refuse).parameters
    with pytest.raises(ModulePreviewError) as excinfo:
        await refuse()
    exc = excinfo.value
    # The same 403 envelope (type module_disabled, module_id) the UI already reads.
    assert isinstance(exc, ModuleDisabledError)
    assert exc.status_code == 403
    assert exc.module_id == "access_control"
    assert "preview" in str(exc.detail)


async def test_access_control_routes_are_closed_through_the_real_loader() -> None:
    """Live on fsdn-lab (2026-12-10) a signed-in POST /access/controllers wrote a row and
    answered 500: the gate refused only an explicit "off" row, which no organization holds
    for a module it can never switch on, and most routes return database objects FastAPI
    cannot serialize. Every route of the preview module must refuse before it runs.
    """
    from app.modules.loader import ModuleLoader

    loader = ModuleLoader()
    loader.discover_modules()
    await loader.load_all_modules()
    app = FastAPI()
    loader.register_routes(app, prefix="/api/v1")

    base = "/api/v1/access_control/access"
    some_id = uuid.uuid4()
    calls = [
        ("POST", f"{base}/controllers"),
        ("GET", f"{base}/controllers"),
        ("POST", f"{base}/doors"),
        ("GET", f"{base}/doors/{some_id}"),
        ("POST", f"{base}/doors/{some_id}/unlock"),
        ("PATCH", f"{base}/cardholders/{some_id}"),
        ("DELETE", f"{base}/schedules/{some_id}"),
        ("GET", f"{base}/credentials"),
        ("GET", f"{base}/events/chain/validate"),
    ]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for method, path in calls:
            response = await client.request(method, path, json={})
            assert response.status_code == 403, (method, path, response.status_code)
            assert "preview" in response.json()["detail"], (method, path)
