# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""R9: an SSID rename to a name the site already has.

F22 refused a create of an SSID name the site already has; a rename by PATCH
/wifi/{id} to such a name still saved, and sent the controller a second SSID of that
name. It is refused (409) before anything is saved or sent, under the same site lock;
the SSID renamed does not count against itself, and a rename to a free name goes on as
before. A VLAN's tag cannot be changed by PATCH (VlanUpdate has no vlan_id)."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy.dialects import postgresql

from app.api.v1.endpoints import network
from app.modules.network.models import WifiNetwork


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


def _stored_wifi(**overrides: Any) -> WifiNetwork:
    values: dict[str, Any] = {
        "id": uuid4(),
        "site_id": uuid4(),
        "controller_id": None,
        "external_id": None,
        "ssid": "guest",
        "security": "open",
        "band": "both",
        "hidden": False,
        "enabled": True,
        "vlan_id": None,
        "client_isolation": False,
        "band_steering": False,
        "fast_roaming": False,
        "rate_limit_enabled": False,
        "rate_limit_up": None,
        "rate_limit_down": None,
        "wifi_metadata": {},
    }
    values.update(overrides)
    return WifiNetwork(**values)


class _Session:
    """The SSID edited is read by its id; a read of the site's SSID records finds
    ``existing``; the site check finds the site. Every statement is kept, in order."""

    def __init__(self, wifi: WifiNetwork, existing: Any = None) -> None:
        self.wifi = wifi
        self.existing = existing
        self.statements: list[Any] = []
        self.commit = AsyncMock()
        self.refresh = AsyncMock()
        self.flush = AsyncMock()

    async def execute(self, stmt: Any) -> Any:
        self.statements.append(stmt)
        result = MagicMock()
        if stmt.column_descriptions[0]["expr"] is WifiNetwork:
            result.scalar_one_or_none.return_value = self.wifi
            result.scalars.return_value.first.return_value = self.existing
        else:
            result.scalar_one_or_none.return_value = uuid4()
        return result


def _sql(stmt: Any) -> str:
    return str(stmt.compile(dialect=postgresql.dialect()))


@pytest.fixture
def pushes(monkeypatch) -> AsyncMock:
    sent = AsyncMock(return_value={"controller_synced": True, "controller_warning": None})
    monkeypatch.setattr(network, "_verify_site_grant", MagicMock())
    monkeypatch.setattr(network, "_push_wifi_to_controller", sent)
    monkeypatch.setattr(network, "_wifi_goes_to_a_controller", AsyncMock(return_value=False))
    return sent


async def test_a_rename_to_a_name_the_site_has_is_refused_before_anything_is_saved(
    pushes,
) -> None:
    wifi = _stored_wifi(ssid="guest")
    session = _Session(wifi, existing=_stored_wifi(ssid="office", site_id=wifi.site_id))

    with pytest.raises(HTTPException) as refused:
        await network.update_wifi(
            str(wifi.id), network.WifiNetworkUpdate(ssid="office"), session, _user()
        )

    assert refused.value.status_code == 409
    assert 'already has an SSID named "office"' in str(refused.value.detail)
    assert "nothing was changed" in str(refused.value.detail)
    assert wifi.ssid == "guest"
    session.commit.assert_not_awaited()
    pushes.assert_not_awaited()


async def test_a_rename_to_a_free_name_is_saved_and_sent(pushes) -> None:
    wifi = _stored_wifi(ssid="guest")
    session = _Session(wifi, existing=None)

    out = await network.update_wifi(
        str(wifi.id), network.WifiNetworkUpdate(ssid="visitors"), session, _user()
    )

    assert out.ssid == "visitors" and wifi.ssid == "visitors"
    session.commit.assert_awaited()
    pushes.assert_awaited_once()


async def test_the_rename_check_reads_the_sites_other_live_ssids_under_its_lock(
    pushes,
) -> None:
    """The site's row is locked before the read, so two renames (or a rename and a
    create) of one name at once are taken one after the other; the SSID renamed is not
    counted, and a removed SSID's name can be taken."""
    wifi = _stored_wifi(ssid="guest")
    session = _Session(wifi, existing=None)

    await network.update_wifi(
        str(wifi.id), network.WifiNetworkUpdate(ssid="visitors"), session, _user()
    )

    sql = [_sql(stmt) for stmt in session.statements]
    locks = [i for i, s in enumerate(sql) if "FOR NO KEY UPDATE" in s and "sites" in s]
    reads = [
        i
        for i, s in enumerate(sql)
        if "network.wifi_networks.ssid =" in s and "network.wifi_networks.id !=" in s
    ]
    assert locks and reads and locks[0] < reads[0], sql
    assert "network.wifi_networks.deleted_at IS NULL" in sql[reads[0]]
    assert "network.wifi_networks.site_id =" in sql[reads[0]]


async def test_an_edit_that_keeps_the_name_reads_no_other_ssid(pushes) -> None:
    """The edit form sends every field on each save: an unchanged name is no rename."""
    wifi = _stored_wifi(ssid="guest", hidden=False)
    session = _Session(wifi, existing=_stored_wifi(ssid="guest", site_id=wifi.site_id))

    out = await network.update_wifi(
        str(wifi.id), network.WifiNetworkUpdate(ssid="guest", hidden=True), session, _user()
    )

    assert out.hidden is True
    assert not any("FOR NO KEY UPDATE" in _sql(stmt) for stmt in session.statements)
    pushes.assert_awaited_once()
