# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A change that FreeSDN itself refuses on an Omada controller names its reason (E1537).

Turning an SSID off on 6.3 answered "controller_error" where the reason was known: the
controller has no such switch for the whole site, and nothing was sent.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio

import app.core.runtime_flags as rf
from app.api.v1.endpoints import network
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.modules.network.models import WifiNetwork
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
    _page,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install
from tests.adapters.omada.test_ssids_on_6_3 import FakeSsidController


class _Controller(FakeSsidController):
    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == "/sites":
            return _ok(_page([{"id": SITE, "name": "hq"}], params))
        return super().route(path, params)


@pytest_asyncio.fixture
async def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    fake = _Controller()
    fake.ssids = {"ssid-a": {"id": "ssid-a", "name": "office", "ssidEnable": True}}
    _install(monkeypatch, fake)  # type: ignore[arg-type]
    monkeypatch.setattr(network, "_get_adapter_for_controller", lambda _ctrl: _adapter())

    org = Organization(name="own refusals", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="hq", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada", site_id=site.id, controller_type="omada", host="192.0.2.60", port=8043
    )
    db_session.add(ctrl)
    await db_session.flush()
    wifi = WifiNetwork(
        site_id=site.id, controller_id=ctrl.id, ssid="staff", external_id="ssid-a", enabled=True
    )
    db_session.add(wifi)
    await db_session.commit()
    user = User(id=uuid4(), organization_id=org.id, role="org_admin", email="a@example.test")
    return SimpleNamespace(
        db=db_session,
        fake=fake,
        site=site,
        wifi=wifi,
        user=CurrentUser(user=user, permissions=["*"], scoped=False),
    )


async def _create(world: SimpleNamespace, ssid: str) -> Any:
    body = network.WifiNetworkCreate(ssid=ssid, security="open", site_id=str(world.site.id))
    return await network.create_wifi(body, session=world.db, _user=world.user)


async def test_a_toggle_the_controller_has_no_switch_for_says_so(world: SimpleNamespace) -> None:
    out = await network.toggle_wifi(
        str(world.wifi.id),
        network.WifiToggleIn(enabled=False),
        session=world.db,
        _user=world.user,
    )

    assert out.controller_synced is False and out.enabled is True
    assert "does not turn an SSID on or off for the whole site" in out.controller_warning
    assert "nothing was sent" in out.controller_warning
    assert "controller_error" not in out.controller_warning
    assert world.fake.sent == []


async def test_a_name_the_controller_has_already_is_named(world: SimpleNamespace) -> None:
    """The reason was the code "duplicate_name"."""
    out = await _create(world, "office")

    assert out.controller_synced is False
    assert "SSID 'office' already exists" in out.controller_warning
    assert world.fake.sent == []


async def test_the_controllers_own_words_stay_out_of_the_reply(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    said = _err(-1001, "Parameter [pmfMode] should be 1 or 2 or 3")
    monkeypatch.setattr(world.fake, "write", lambda *_args: said)

    out = await _create(world, "guests")

    assert out.controller_synced is False
    assert "controller_error" in out.controller_warning
    assert "pmfMode" not in out.controller_warning
