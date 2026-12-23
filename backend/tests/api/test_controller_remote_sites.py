# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``GET /controllers/{id}/remote-sites`` connects like every other live read.

The route built its own adapter settings and left out the Proxmox API token, so a
token-only Proxmox controller tried a ticket login with an empty password and answered
502 (found by the office read-only sweep, 2026-12-08).
And only Omada lists sites: any other adapter answers the base stub's NOT_SUPPORTED
result, which the route (and the pre-creation probe) returned as ``remote_sites``
with a 200. Now it is a 501 that says the controller has no sites to map.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.adapters.registry import adapter_registry
from app.api.v1.endpoints import controllers
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Site, User
from app.schemas.core import ControllerProbe

UNSUPPORTED = AdapterResult.fail("get_sites is not implemented", error_code="NOT_SUPPORTED")
SITES = [{"id": "s-1", "name": "Default"}]


def _controller(kind: str, *, password: str = "", config: dict[str, Any] | None = None):
    org, site_id = uuid4(), uuid4()
    site = Site(id=site_id, name="Lab", slug=site_id.hex, organization_id=org)
    row = Controller(
        id=uuid4(),
        name=f"{kind} controller",
        controller_type=kind,
        site_id=site_id,
        site=site,
        host="192.0.2.21",
        port=8006,
        use_ssl=True,
        verify_ssl=False,
        config={
            "username": "freesdn@pve" if kind == "proxmox" else "freesdn",
            "password": password,
            **(config or {}),
        },
        status="connected",
        sync_enabled=True,
        sync_interval_seconds=300,
        is_active=True,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    user = CurrentUser(
        user=User(
            id=uuid4(),
            email="admin@example.invalid",
            organization_id=org,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["controller:read", "controller:create"],
        accessible_site_ids=set(),
    )
    session = MagicMock()
    session.execute = AsyncMock(
        side_effect=[
            MagicMock(scalar_one_or_none=lambda: row),
            MagicMock(scalars=lambda: MagicMock(all=lambda: [site])),
        ]
    )
    return SimpleNamespace(row=row, user=user, session=session)


def _adapter(monkeypatch: pytest.MonkeyPatch, sites: Any) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    class _Adapter:
        async def __aenter__(self) -> _Adapter:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def get_sites(self) -> Any:
            return sites

    def create(**kwargs: Any) -> _Adapter:
        seen.update(kwargs)
        return _Adapter()

    monkeypatch.setattr(adapter_registry, "create_adapter", create)
    return seen


async def test_a_token_only_proxmox_controller_connects_with_its_token(monkeypatch) -> None:
    c = _controller(
        "proxmox",
        config={"token_id": "freesdn@pve!lab", "token_secret": "s3cret", "realm": "pve"},
    )
    seen = _adapter(monkeypatch, UNSUPPORTED)
    with pytest.raises(HTTPException) as caught:
        await controllers.get_controller_remote_sites(c.row.id, c.user, c.session)
    assert seen["token_id"] == "freesdn@pve!lab"
    assert seen["token_secret"] == "s3cret"
    assert seen["realm"] == "pve"
    # Site mapping is Omada's only: 501 saying so, not 200 with a failure.
    assert caught.value.status_code == 501
    assert caught.value.detail == (
        "Site mapping covers Omada controllers only; it does not apply to a proxmox controller."
    )


async def test_truenas_connects_with_its_stored_secret(monkeypatch) -> None:
    """E625: the adapter tells whether it is a key or a login password, not the route."""
    c = _controller("truenas", password="1-abcdef")
    seen = _adapter(monkeypatch, UNSUPPORTED)
    with pytest.raises(HTTPException) as caught:
        await controllers.get_controller_remote_sites(c.row.id, c.user, c.session)
    assert seen["password"] == "1-abcdef" and "api_key" not in seen
    assert caught.value.status_code == 501


async def test_omada_sites_are_listed(monkeypatch) -> None:
    c = _controller("omada")
    _adapter(monkeypatch, SITES)
    answer = await controllers.get_controller_remote_sites(c.row.id, c.user, c.session)
    assert answer["remote_sites"] == SITES
    assert answer["freesdn_sites"] == [{"id": str(c.row.site_id), "name": "Lab"}]


async def test_a_successful_result_is_unwrapped(monkeypatch) -> None:
    c = _controller("omada")
    _adapter(monkeypatch, AdapterResult.ok(data=SITES))
    answer = await controllers.get_controller_remote_sites(c.row.id, c.user, c.session)
    assert answer["remote_sites"] == SITES


async def test_the_probe_says_a_controller_has_no_sites(monkeypatch) -> None:
    c = _controller("truenas")
    seen = _adapter(monkeypatch, UNSUPPORTED)
    probe = ControllerProbe(
        controller_type="truenas", host="192.0.2.30", port=443, username="u", password="p"
    )
    with pytest.raises(HTTPException) as caught:
        await controllers.probe_remote_sites(probe, c.user, c.session)
    assert caught.value.status_code == 501
    assert caught.value.detail == (
        "Site mapping covers Omada controllers only; it does not apply to a truenas controller."
    )
    assert seen["password"] == "p" and "api_key" not in seen  # E625: the adapter's to tell


async def test_a_unifi_console_is_not_said_to_have_no_sites(monkeypatch) -> None:
    # A UniFi console has sites; FreeSDN maps Omada's only. The 501 said the console had
    # "no sites of its own" (lab read pass, 2026-12-15).
    c = _controller("unifi")
    _adapter(monkeypatch, UNSUPPORTED)
    from app.api.v1.endpoints import unifi_deps

    async def pooled(_controller: Any) -> Any:  # the console's shared session
        return adapter_registry.create_adapter()

    monkeypatch.setattr(unifi_deps, "shared_unifi_adapter", pooled)
    with pytest.raises(HTTPException) as caught:
        await controllers.get_controller_remote_sites(c.row.id, c.user, c.session)
    assert caught.value.status_code == 501
    assert "no sites" not in str(caught.value.detail)
    assert caught.value.detail == (
        "Site mapping covers Omada controllers only; it does not apply to a unifi controller."
    )
