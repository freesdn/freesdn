# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""(High)a VLAN or SSID write whose answer was lost keeps the controller the
push tied its record to.

A record without a controller takes its site's one when it is pushed. The 502 a lost
answer gets made the request's session roll back, and that undid the tie: the record's
next edit went to whatever controller the site had then, with the first one's id.
Real PostgreSQL; the session is rolled back after the 502 as ``get_session`` does.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from app.adapters.exceptions import AdapterOutcomeUnknownError, leaves_outcome_unknown
from app.api.v1.endpoints import network as ep
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.modules.network.models import Network, WifiNetwork


@pytest_asyncio.fixture
async def world(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = Organization(name="lost answers", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="office omada",
        site_id=site.id,
        controller_type="omada",
        host="192.0.2.41",
        port=443,
        config={},
    )
    db_session.add(ctrl)
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=f"lo-{uuid4().hex[:8]}",
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()
    await db_session.commit()
    monkeypatch.setattr(ep, "_get_adapter_for_controller", AsyncMock(return_value=object()))

    async def _lost(_session: Any, **_kwargs: Any) -> Any:
        raise AdapterOutcomeUnknownError("the controller's answer was lost")

    monkeypatch.setattr(ep, "write_through_staging", _lost)
    return ctrl, site, CurrentUser(user=user, permissions=["*"], scoped=False)


async def _answered_unknown(db_session, call: Any) -> None:
    with pytest.raises(HTTPException) as raised:
        await call
    assert raised.value.status_code == 502 and leaves_outcome_unknown(raised.value)
    # As get_session does on the 502.
    await db_session.rollback()


async def test_a_vlan_update_whose_answer_was_lost_keeps_its_controller(db_session, world) -> None:
    ctrl, site, user = world
    net = Network(
        site_id=site.id, external_id="net-30", name="cameras", vlan_id=30, network_metadata={}
    )
    db_session.add(net)
    await db_session.commit()
    assert net.controller_id is None

    await _answered_unknown(
        db_session,
        ep.update_vlan(str(net.id), ep.VlanUpdate(name="cams"), session=db_session, _user=user),
    )

    await db_session.refresh(net)
    assert net.controller_id == ctrl.id
    assert net.name == "cams"


async def test_an_ssid_update_whose_answer_was_lost_keeps_its_controller(db_session, world) -> None:
    ctrl, site, user = world
    wifi = WifiNetwork(
        site_id=site.id,
        external_id="ssid-1",
        ssid="net",
        security="open",
        band="both",
        hidden=False,
        enabled=True,
        client_isolation=False,
        band_steering=False,
        fast_roaming=False,
        rate_limit_enabled=False,
        wifi_metadata={},
    )
    db_session.add(wifi)
    await db_session.commit()
    assert wifi.controller_id is None

    await _answered_unknown(
        db_session,
        ep.update_wifi(
            str(wifi.id), ep.WifiNetworkUpdate(ssid="renamed"), session=db_session, _user=user
        ),
    )

    await db_session.refresh(wifi)
    assert wifi.controller_id == ctrl.id
    assert wifi.ssid == "renamed"


class _CommitFails:
    """A session whose commit fails (the database went away after the push)."""

    def __init__(self) -> None:
        self.rolled_back = 0

    async def commit(self) -> None:
        raise ConnectionResetError("the database connection was lost")

    async def rollback(self) -> None:
        self.rolled_back += 1


async def test_a_lost_answer_whose_record_cannot_be_saved_is_still_answered_unknown() -> None:
    """(High)the commit's error escaped before the marked 502, so the
    operator got a generic failure for a write the controller may have made."""
    session = _CommitFails()
    sync = {
        "controller_warning": "the controller's answer to the VLAN update was lost",
        "controller_warning_code": ep.OUTCOME_UNKNOWN_CODE,
    }

    with pytest.raises(HTTPException) as raised:
        await ep._answer_outcome_unknown(session, sync)  # type: ignore[arg-type]

    assert raised.value.status_code == 502 and leaves_outcome_unknown(raised.value)
    assert str(raised.value.detail).startswith("the controller's answer to the VLAN update")
    assert "could not save which controller" in str(raised.value.detail)
    assert session.rolled_back == 1


class _SavedOnceThenGone:
    """A session that saves the new record, then loses the database before the second
    commit (the one that records whether the controller took the VLAN)."""

    def __init__(self) -> None:
        self.commits = 0
        self.rolled_back = 0

    async def execute(self, _query: Any) -> Any:
        return SimpleNamespace(scalar_one_or_none=uuid4)  # the site exists

    def add(self, _obj: Any) -> None:
        return None

    async def refresh(self, obj: Any) -> None:
        obj.id = uuid4()

    async def commit(self) -> None:
        self.commits += 1
        if self.commits > 1:
            raise ConnectionResetError("the database connection was lost")

    async def rollback(self) -> None:
        self.rolled_back += 1


async def test_a_vlan_create_whose_answer_was_lost_and_record_cannot_be_saved_is_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F71: a create whose answer was lost committed its record's controller marks
    before the outcome helper, so a commit failing there escaped as a database error
    (a 500) for a VLAN the controller may have made; it is the marked 502."""
    sync = {
        "controller_synced": False,
        "controller_warning": "the controller's answer to the VLAN create was lost",
        "controller_warning_code": ep.OUTCOME_UNKNOWN_CODE,
    }
    monkeypatch.setattr(ep, "_push_vlan_to_controller", AsyncMock(return_value=sync))
    monkeypatch.setattr(ep, "_refuse_a_second_vlan", AsyncMock())
    session = _SavedOnceThenGone()
    user = CurrentUser(
        user=User(id=uuid4(), organization_id=uuid4(), role="org_admin"),
        permissions=["*"],
        scoped=False,
    )

    with pytest.raises(HTTPException) as raised:
        await ep.create_vlan(
            ep.VlanCreate(vlan_id=40, name="lost", site_id=str(uuid4())),
            session=session,  # type: ignore[arg-type]
            _user=user,
        )

    assert raised.value.status_code == 502 and leaves_outcome_unknown(raised.value)
    assert str(raised.value.detail).startswith("the controller's answer to the VLAN create")
    assert "could not save which controller" in str(raised.value.detail)
    assert session.rolled_back == 1
