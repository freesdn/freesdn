"""The controller routes refuse a PBX's pairing row before any connection.

Staging a FreePBX change makes a ``controllers`` row with the PBX's id (``paired_from:
voip.pbx``) only so the pending change has a controller; it holds no login, the PBX's own
row does. Lab sweep 2026-12-10: the live routes (health, logs, topology, Wi-Fi, ...), the
connection test and the remote-sites read built an adapter from that row, tried the PBX
with an empty login and answered 502 "Authentication failed. Verify your username and
password" after a one-second attempt. Now they answer 409 naming where the PBX is
managed, and no adapter is built.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.registry import adapter_registry
from app.api.v1.endpoints import controllers
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Site, User


def _setup(config: dict[str, Any], kind: str = "freepbx") -> SimpleNamespace:
    org, site_id = uuid4(), uuid4()
    site = Site(id=site_id, organization_id=org, name="Lab", slug=site_id.hex)
    row = Controller(
        id=uuid4(),
        site=site,
        site_id=site_id,
        controller_type=kind,
        name="lab-freepbx",
        host="192.0.2.16",
        port=443,
        use_ssl=True,
        verify_ssl=True,
        status="unknown",
        config=config,
    )
    user = CurrentUser(
        user=User(id=uuid4(), organization_id=org, role="org_admin", is_active=True),
        permissions=["controller:read", "controller:update"],
        accessible_site_ids=set(),
    )
    session = MagicMock()
    session.execute = AsyncMock(return_value=MagicMock(scalar_one_or_none=lambda: row))
    session.commit = AsyncMock()
    return SimpleNamespace(row=row, user=user, session=session)


@pytest.fixture
def built(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every adapter the routes build (none may be built for a pairing row)."""
    made: list[str] = []

    def factory(*, adapter_id: str, **_: Any) -> Any:
        made.append(adapter_id)
        raise RuntimeError("stop after the adapter is built")

    monkeypatch.setattr(adapter_registry, "create_adapter", factory)
    return made


def _assert_refused(exc: pytest.ExceptionInfo[HTTPException]) -> None:
    assert exc.value.status_code == 409
    assert "managed under VoIP" in str(exc.value.detail)
    assert "lab-freepbx" in str(exc.value.detail)


PAIR = {"paired_from": "voip.pbx"}


async def test_the_live_routes_refuse_the_pairing_row(built: list[str]) -> None:
    s = _setup(PAIR)
    with pytest.raises(HTTPException) as exc:
        await controllers._get_controller_and_adapter(s.row.id, s.session, s.user)
    _assert_refused(exc)
    assert built == []


async def test_the_connection_test_refuses_the_pairing_row(built: list[str]) -> None:
    s = _setup(PAIR)
    with pytest.raises(HTTPException) as exc:
        await controllers.test_controller_connection(s.row.id, s.user, s.session)
    _assert_refused(exc)
    assert built == []


async def test_the_remote_sites_read_refuses_the_pairing_row(built: list[str]) -> None:
    s = _setup(PAIR)
    with pytest.raises(HTTPException) as exc:
        await controllers.get_controller_remote_sites(s.row.id, s.user, s.session)
    _assert_refused(exc)
    assert built == []


async def test_sync_now_refuses_the_pairing_row(built: list[str]) -> None:
    """E1422: it answered "Sync started" and the entry then said "Discovery failed"."""
    s = _setup(PAIR)
    s.row.is_active = True
    later = MagicMock()
    with pytest.raises(HTTPException) as exc:
        await controllers.sync_controller(s.row.id, s.user, s.session, later)
    _assert_refused(exc)
    assert built == [] and s.row.status == "unknown"
    later.add_task.assert_not_called()
    s.session.commit.assert_not_awaited()


@pytest.mark.parametrize("config", [{}, {"paired_from": "firewall.gateway"}, None])
async def test_any_other_row_still_builds_its_adapter(
    built: list[str], config: dict[str, Any] | None
) -> None:
    s = _setup(config or {}, kind="opnsense")
    s.row.config = config
    with pytest.raises(RuntimeError, match="stop after the adapter is built"):
        await controllers._get_controller_and_adapter(s.row.id, s.session, s.user)
    assert built == ["opnsense"]
