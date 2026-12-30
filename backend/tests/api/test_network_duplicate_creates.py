# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""F22: a VLAN or SSID create at a site that already has one of that tag or name.

It saved a second record and sent the VLAN or SSID to the controller again; a retry
after a lost controller answer (the 502 outcome_unknown) made one. It is refused (409)
before anything is saved or sent; a create of a new tag or name goes on as before."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy.dialects import postgresql

from app.api.v1.endpoints import network
from app.modules.network.models import Network, WifiNetwork


def _user() -> Any:
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["config:write"], accessible_site_ids=set())


class _Session:
    """The site check finds the site; a read of the site's VLAN or SSID records finds
    ``existing``. Every statement is kept, in order."""

    def __init__(self, existing: Any = None) -> None:
        self.existing = existing
        self.statements: list[Any] = []
        self.add = MagicMock()
        self.commit = AsyncMock()
        self.refresh = AsyncMock()
        self.flush = AsyncMock()

    async def execute(self, stmt: Any) -> Any:
        self.statements.append(stmt)
        result = MagicMock()
        read = stmt.column_descriptions[0]["expr"]
        if read is Network or read is WifiNetwork:
            result.scalars.return_value.first.return_value = self.existing
        else:
            result.scalar_one_or_none.return_value = uuid4()
        return result


def _sql(stmt: Any) -> str:
    return str(stmt.compile(dialect=postgresql.dialect()))


@pytest.fixture
def pushes(monkeypatch) -> dict[str, AsyncMock]:
    synced = {"controller_synced": True, "controller_warning": None}
    sent = {
        "vlan": AsyncMock(return_value=dict(synced)),
        "wifi": AsyncMock(return_value=dict(synced)),
    }
    monkeypatch.setattr(network, "_verify_site_grant", MagicMock())
    monkeypatch.setattr(network, "_push_vlan_to_controller", sent["vlan"])
    monkeypatch.setattr(network, "_push_wifi_to_controller", sent["wifi"])
    monkeypatch.setattr(network, "_wifi_goes_to_a_controller", AsyncMock(return_value=False))
    return sent


async def test_a_second_vlan_of_a_tag_at_a_site_is_refused_before_anything_is_saved(
    pushes,
) -> None:
    site_id = str(uuid4())
    session = _Session(existing=Network(name="guests", vlan_id=20, site_id=site_id))
    data = network.VlanCreate(name="guests", vlan_id=20, site_id=site_id)

    with pytest.raises(HTTPException) as refused:
        await network.create_vlan(data, session, _user())

    assert refused.value.status_code == 409
    assert "already has VLAN 20 (guests)" in str(refused.value.detail)
    assert "nothing was saved" in str(refused.value.detail)
    session.add.assert_not_called()
    session.commit.assert_not_awaited()
    pushes["vlan"].assert_not_awaited()


async def test_a_vlan_of_a_new_tag_is_saved_and_sent(pushes) -> None:
    session = _Session(existing=None)
    data = network.VlanCreate(name="guests", vlan_id=20, site_id=str(uuid4()))

    out = await network.create_vlan(data, session, _user())

    assert out.vlan_id == 20 and out.controller_synced is True
    session.add.assert_called_once()
    pushes["vlan"].assert_awaited_once()


async def test_a_second_ssid_of_a_name_at_a_site_is_refused_before_anything_is_saved(
    pushes,
) -> None:
    site_id = str(uuid4())
    session = _Session(existing=WifiNetwork(ssid="office", site_id=site_id))
    data = network.WifiNetworkCreate(ssid="office", site_id=site_id, password="test-key-1")

    with pytest.raises(HTTPException) as refused:
        await network.create_wifi(data, session, _user())

    assert refused.value.status_code == 409
    assert 'already has an SSID named "office"' in str(refused.value.detail)
    session.add.assert_not_called()
    session.commit.assert_not_awaited()
    pushes["wifi"].assert_not_awaited()


async def test_an_ssid_of_a_new_name_is_saved_and_sent(pushes) -> None:
    async def _controller_takes_it(_session: Any, wifi: WifiNetwork, **_kw: Any) -> dict[str, Any]:
        wifi.controller_id = uuid4()  # as the real one notes it
        return {"controller_synced": True, "controller_warning": None}

    pushes["wifi"].side_effect = _controller_takes_it
    session = _Session(existing=None)
    data = network.WifiNetworkCreate(ssid="office", site_id=str(uuid4()), password="test-key-1")

    out = await network.create_wifi(data, session, _user())

    assert out.ssid == "office" and out.controller_synced is True
    session.add.assert_called_once()
    pushes["wifi"].assert_awaited_once()


@pytest.mark.parametrize(
    ("kind", "table", "matched"),
    [
        ("vlan", "network.vlans", "network.vlans.vlan_id"),
        ("wifi", "network.wifi_networks", "network.wifi_networks.ssid"),
    ],
)
async def test_the_read_is_of_the_sites_live_records_under_the_sites_lock(
    pushes, kind, table, matched
) -> None:
    """Only live records of the site count (a removed VLAN's tag can be made again), and
    the site's row is locked first, so a double submit's second create reads the first's
    record."""
    session = _Session(existing=None)
    site_id = str(uuid4())
    if kind == "vlan":
        data: Any = network.VlanCreate(name="guests", vlan_id=20, site_id=site_id)
        await network.create_vlan(data, session, _user())
    else:
        data = network.WifiNetworkCreate(ssid="office", site_id=site_id, password="test-key-1")
        await network.create_wifi(data, session, _user())

    sql = [_sql(stmt) for stmt in session.statements]
    (read,) = [i for i, text in enumerate(sql) if f"FROM {table}" in text]
    (lock,) = [i for i, text in enumerate(sql) if "FOR NO KEY UPDATE" in text]
    assert lock < read
    assert "FROM core.sites" in sql[lock]
    assert f"{table}.site_id" in sql[read] and matched in sql[read]
    assert f"{table}.deleted_at IS NULL" in sql[read]
