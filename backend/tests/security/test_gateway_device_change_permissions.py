# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What changes a gateway needs more than the permission to look at one.

* A service restart and a backup on the gateway (``/gateway/diagnostics/...``) asked for
  ``gateway.diagnostics``, which operators hold for ping and traceroute. The firewall
  module's own service control and backup ask for ``firewall.manage_rules``: so do these.
* "Reapply" on a drift event starts a VLAN distribution and asked for ``gateway.drift``
  alone. It needs ``gateway.distribute`` too, as every other start of a distribution.
  Accepting or ignoring an event changes FreeSDN's record only, and is as before.
* "Reapply" in read-only mode queued a distribution that is refused in the background, and
  marked the event fixed.

Through HTTP with the roles' own permissions, on real rows.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

import app.core.runtime_flags as runtime_flags
from app.adapters.base import AdapterResult
from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    CurrentUser,
    get_current_user_optional,
)
from app.db.session import get_session
from app.models.core import User
from app.modules.gateway.api import drift_api, passthrough_api
from app.modules.gateway.models import (
    CanonicalVLAN,
    DriftEvent,
    NetworkRole,
    SiteRoleAssignment,
    SiteRoleMap,
)
from app.modules.gateway.tasks import distribution_tasks
from tests.modules.test_gateway_sync_vendor_values import _gateway

ROLES = ("super_admin", "admin", "org_admin", "site_admin", "operator", "viewer")


class _Box:
    """The gateway: what reaches it."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def __aenter__(self) -> _Box:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def create_backup(self) -> AdapterResult:
        self.calls.append("create_backup")
        return AdapterResult.ok(data=[])

    async def restart_service(self, name: str) -> AdapterResult:
        self.calls.append(f"restart {name}")
        return AdapterResult.ok(data={"restarted": name})

    async def run_ping(self, target: str, count: int = 4) -> AdapterResult:
        return AdapterResult.ok(data={"target": target})


def _user(
    role: str,
    org_id: UUID,
    *,
    grants: dict[UUID, str] | None = None,
    also: tuple[str, ...] = (),
) -> CurrentUser:
    """A user of ``role`` with that role's own permissions."""
    return CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:8]}@example.com",
            organization_id=org_id,
            role=role,
            hashed_password="x",
            is_active=True,
        ),
        permissions=[*DEFAULT_ROLE_PERMISSIONS[role], *also],
        accessible_site_ids=set(grants or {}),
        site_access_levels=dict(grants or {}),
    )


@pytest_asyncio.fixture
async def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[Any]:
    """A site with its brain, a VLAN and an open "VLAN missing" event."""
    gw = await _gateway(db_session, "mikrotik")
    vlan = CanonicalVLAN(
        organization_id=gw.org_id,
        site_id=gw.site_id,
        vlan_id=78,
        name="cams",
        subnet="10.252.78.0/24",
        gateway_ip="10.252.78.1",
        dhcp_enabled=False,
    )
    role_map = SiteRoleMap(organization_id=gw.org_id, site_id=gw.site_id)
    role_map.assignments = [
        SiteRoleAssignment(gateway_id=gw.id, device_type="gateway", role=NetworkRole.BRAIN)
    ]
    db_session.add_all([vlan, role_map])
    await db_session.flush()
    event = DriftEvent(
        organization_id=gw.org_id,
        site_id=gw.site_id,
        device_id=gw.id,
        drift_type="resource_missing",
        resource_type="vlan",
        resource_id=vlan.id,
        severity="critical",
        message="VLAN 78 is missing",
    )
    db_session.add(event)
    await db_session.commit()

    w = SimpleNamespace(gw=gw, vlan=vlan, event=event, box=_Box(), sent=[], read_only=False)
    w.user = None

    async def _audited(_db: Any, *, perform: Any, **_k: Any) -> Any:
        return await perform()

    async def _refreshed() -> None:
        return None

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: w.read_only)
    monkeypatch.setattr(runtime_flags, "refresh_adapter_read_only", _refreshed)
    monkeypatch.setattr(passthrough_api, "build_adapter", lambda _gw: w.box)
    monkeypatch.setattr(passthrough_api, "audited_device_action", _audited)
    monkeypatch.setattr(
        distribution_tasks.execute_distribution, "delay", lambda *args, **_k: w.sent.append(args)
    )

    app = FastAPI()
    app.include_router(passthrough_api.router)
    app.include_router(drift_api.router)
    app.dependency_overrides[get_current_user_optional] = lambda: w.user
    app.dependency_overrides[get_session] = lambda: db_session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        w.http = http
        yield w


async def _backup(w: Any) -> int:
    reply = await w.http.post("/diagnostics/backup", params={"gateway_id": str(w.gw.id)})
    return int(reply.status_code)


async def _restart(w: Any) -> int:
    body = {"gateway_id": str(w.gw.id), "service_name": "dnsmasq"}
    return int((await w.http.post("/diagnostics/restart-service", json=body)).status_code)


async def _ping(w: Any) -> int:
    body = {"gateway_id": str(w.gw.id), "target": "192.0.2.1"}
    return int((await w.http.post("/diagnostics/ping", json=body)).status_code)


async def _resolve(w: Any, resolution: str) -> int:
    reply = await w.http.post(
        f"/drift/events/{w.event.id}/resolve", json={"resolution": resolution}
    )
    w.said = reply.text
    return int(reply.status_code)


@pytest.mark.parametrize("call", [_backup, _restart])
async def test_an_operator_does_not_change_a_gateway(world: Any, call: Any) -> None:
    """``gateway.diagnostics`` was enough. The roles that may are the ones of the firewall
    module's own service control."""
    codes = {}
    for role in ROLES:
        world.user = _user(role, world.gw.org_id)
        world.box.calls.clear()
        codes[role] = await call(world)
        assert bool(world.box.calls) == (codes[role] == 200), role

    assert codes == {
        "super_admin": 200,
        "admin": 200,
        "org_admin": 200,
        "site_admin": 200,
        "operator": 403,
        "viewer": 403,
    }


async def test_an_operator_still_runs_diagnostics(world: Any) -> None:
    world.user = _user("operator", world.gw.org_id)
    assert await _ping(world) == 200


@pytest.mark.parametrize("call", [_backup, _restart])
async def test_a_read_grant_or_read_only_mode_keeps_a_gateway_as_it_is(
    world: Any, call: Any
) -> None:
    site, org = world.gw.site_id, world.gw.org_id
    for grants, code in (({site: "read"}, 403), ({uuid4(): "admin"}, 404)):
        world.user = _user("site_admin", org, grants=grants)
        assert await call(world) == code
    world.user = _user("site_admin", org, grants={site: "write"})
    world.read_only = True
    assert await call(world) == 403
    assert world.box.calls == []

    world.read_only = False
    assert await call(world) == 200


@pytest.mark.parametrize("role", ["site_admin", "operator"])
async def test_reapply_needs_the_permission_to_distribute(
    world: Any, db_session: Any, role: str
) -> None:
    """``gateway.drift`` alone started a distribution."""
    world.user = _user(role, world.gw.org_id)

    assert await _resolve(world, "reapply") == 403
    assert "gateway.distribute" in world.said
    await db_session.refresh(world.event)
    assert (world.event.resolution, world.event.resolved_at) == ("pending", None)
    assert world.sent == []

    assert await _resolve(world, "ignore") == 200
    assert await _resolve(world, "accept") == 409  # resolved once (E1340)


async def test_reapply_by_who_may_distribute(world: Any) -> None:
    world.user = _user("org_admin", world.gw.org_id)
    assert await _resolve(world, "reapply") == 200
    assert world.sent == [(str(world.vlan.id), str(world.gw.site_id))]


async def test_reapply_in_read_only_mode_leaves_the_event_open(world: Any, db_session: Any) -> None:
    """The distribution is refused in the background, where nobody sees it: the event was
    marked fixed with nothing sent."""
    world.user, world.read_only = _user("org_admin", world.gw.org_id), True

    assert await _resolve(world, "reapply") == 403
    assert "Read-only mode is on" in world.said
    await db_session.refresh(world.event)
    assert (world.event.resolution, world.sent) == ("pending", [])

    assert await _resolve(world, "ignore") == 200


async def test_reapply_is_held_to_the_site_grant(world: Any, db_session: Any) -> None:
    """For a user who may distribute and is limited to sites."""
    org, may = world.gw.org_id, ("gateway.distribute",)
    for grants, code in (({world.gw.site_id: "read"}, 403), ({uuid4(): "admin"}, 404)):
        world.user = _user("site_admin", org, grants=grants, also=may)
        assert await _resolve(world, "reapply") == code
    await db_session.refresh(world.event)
    assert (world.event.resolution, world.sent) == ("pending", [])

    world.user = _user("site_admin", org, grants={world.gw.site_id: "write"}, also=may)
    assert await _resolve(world, "reapply") == 200
    assert len(world.sent) == 1
