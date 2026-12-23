# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A teardown and a push of the same tunnel never run between each other's sides.

Release gate 10, each is one change group, and a device turn
is taken write by write, so nothing serialized the two groups. A teardown removed
side A, a reprovision put A back, the teardown removed side B and deleted the
record: A stayed configured with nothing in FreeSDN pointing at it. Both routes
now hold the tunnel's row (``FOR UPDATE``) from their first read to their commit;
these tests run the two routes on two real PostgreSQL sessions. the
one-side ``push-config/{side}`` route (and key generation) take the same turn.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete

import app.api.v1.endpoints.vpn_orchestration as ep
from app.db.session import CelerySessionLocal
from app.models.core import Organization, Site
from app.models.vpn import SiteToSiteTunnel
from app.services.vpn_orchestration import VPNOrchestrationService

# How long a route that ought to wait is given to show it does not.
SETTLE = 0.6


@pytest_asyncio.fixture
async def tunnel(monkeypatch: pytest.MonkeyPatch):
    org, site_a, site_b, tunnel_id = uuid4(), uuid4(), uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org, name="Tunnel turns", slug="turns-" + org.hex))
        await db.flush()
        for site in (site_a, site_b):
            db.add(
                Site(id=site, name=f"s-{site.hex[:6]}", slug="t-" + site.hex, organization_id=org)
            )
        await db.flush()
        db.add(
            SiteToSiteTunnel(
                id=tunnel_id,
                organization_id=org,
                site_a_id=site_a,
                site_b_id=site_b,
                status="active",
            )
        )
        await db.commit()
    monkeypatch.setattr(ep, "_org_id", lambda _user: org)
    monkeypatch.setattr(ep, "_assert_tunnel_sites", lambda *_a, **_k: None)
    try:
        yield tunnel_id
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(SiteToSiteTunnel).where(SiteToSiteTunnel.id == tunnel_id))
            await db.execute(delete(Site).where(Site.id.in_([site_a, site_b])))
            await db.execute(delete(Organization).where(Organization.id == org))
            await db.commit()


class _Gateways:
    """Records what reached the gateways; ``hold`` keeps the first change on them."""

    def __init__(self) -> None:
        self.log: list[str] = []
        self.hold = asyncio.Event()
        self.holding = asyncio.Event()

    async def remove(self, _service: object, _tunnel: object) -> bool:
        self.log.append("teardown: removing")
        self.holding.set()
        await self.hold.wait()
        self.log.append("teardown: removed")
        return True

    async def push(self, _service: object, tunnel: SiteToSiteTunnel) -> bool:
        self.log.append("reprovision: pushing")
        self.holding.set()
        await self.hold.wait()
        self.log.append("reprovision: pushed")
        tunnel.status = "active"
        return True


@pytest.fixture
def gateways(monkeypatch: pytest.MonkeyPatch) -> _Gateways:
    g = _Gateways()
    # Plain functions, so the service binds itself as their first argument.
    monkeypatch.setattr(
        VPNOrchestrationService, "_remove_from_gateways", lambda svc, t, **_kw: g.remove(svc, t)
    )
    monkeypatch.setattr(
        VPNOrchestrationService, "_reprovision_tunnel", lambda svc, t, **_kw: g.push(svc, t)
    )
    return g


async def _push_side(tunnel_id, gateways: _Gateways):
    """The one-side push route, with the gateway write stood in for by ``hold``: it
    begins once the route has loaded the tunnel, as the real push does."""
    from app.api.v1.endpoints import vpn as vpn_api
    from app.services.vpn_key_exchange import VPNKeyExchangeService

    real = VPNKeyExchangeService._load_tunnel

    async def _load(self, tunnel_id, org_id, **kw):
        tunnel = await real(self, tunnel_id, org_id, **kw)
        gateways.log.append("push: pushing")
        gateways.holding.set()
        await gateways.hold.wait()
        gateways.log.append("push: pushed")
        return tunnel

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(VPNKeyExchangeService, "_load_tunnel", _load)
        org = ep._org_id(None)
        mp.setattr(vpn_api, "_org_id", lambda _user: org)
        async with CelerySessionLocal() as db:
            answer = await vpn_api.push_tunnel_config(
                tunnel_id, "a", session=db, current_user=SimpleNamespace()
            )
            await db.commit()
            return answer


async def _teardown(tunnel_id):
    async with CelerySessionLocal() as db:
        return await ep.teardown_tunnel(tunnel_id, local_only=False, db=db, user=SimpleNamespace())


async def _reprovision(tunnel_id):
    async with CelerySessionLocal() as db:
        return await ep.tunnel_action(
            tunnel_id, ep.TunnelActionRequest(action="reprovision"), db=db, user=SimpleNamespace()
        )


async def _settle(gateways: _Gateways, *tasks: asyncio.Task) -> None:
    """Let both routes end whatever an assertion found: a route still holding the
    tunnel's row would keep the fixture's cleanup waiting for ever."""
    gateways.hold.set()
    _, pending = await asyncio.wait(tasks, timeout=10)
    for task in pending:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def test_a_reprovision_waits_for_a_teardown_and_then_finds_it_gone(tunnel, gateways):
    down = asyncio.create_task(_teardown(tunnel))
    up: asyncio.Task | None = None
    try:
        await asyncio.wait_for(gateways.holding.wait(), 10)
        up = asyncio.create_task(_reprovision(tunnel))
        await asyncio.sleep(SETTLE)

        # The teardown holds the tunnel: the reprovision has pushed nothing.
        assert gateways.log == ["teardown: removing"]

        gateways.hold.set()
        await asyncio.wait_for(down, 10)
        with pytest.raises(HTTPException) as gone:
            await asyncio.wait_for(up, 10)
        assert gone.value.status_code == 404
        assert gateways.log == ["teardown: removing", "teardown: removed"]
    finally:
        await _settle(gateways, *(t for t in (down, up) if t is not None))


async def test_a_teardown_waits_for_a_reprovision_and_then_removes_what_it_pushed(tunnel, gateways):
    up = asyncio.create_task(_reprovision(tunnel))
    down: asyncio.Task | None = None
    try:
        await asyncio.wait_for(gateways.holding.wait(), 10)
        down = asyncio.create_task(_teardown(tunnel))
        await asyncio.sleep(SETTLE)

        assert gateways.log == ["reprovision: pushing"]

        gateways.hold.set()
        answer = await asyncio.wait_for(up, 10)
        assert answer.success
        await asyncio.wait_for(down, 10)
        assert gateways.log == [
            "reprovision: pushing",
            "reprovision: pushed",
            "teardown: removing",
            "teardown: removed",
        ]
    finally:
        await _settle(gateways, *(t for t in (up, down) if t is not None))
    async with CelerySessionLocal() as db:
        assert await db.get(SiteToSiteTunnel, tunnel) is None


async def test_a_one_side_push_waits_for_a_teardown_and_then_finds_it_gone(tunnel, gateways):
    down = asyncio.create_task(_teardown(tunnel))
    push: asyncio.Task | None = None
    try:
        await asyncio.wait_for(gateways.holding.wait(), 10)
        gateways.holding.clear()
        push = asyncio.create_task(_push_side(tunnel, gateways))
        await asyncio.sleep(SETTLE)

        # The teardown holds the tunnel: the push has not even loaded it.
        assert gateways.log == ["teardown: removing"]

        gateways.hold.set()
        await asyncio.wait_for(down, 10)
        with pytest.raises(HTTPException) as gone:
            await asyncio.wait_for(push, 10)
        assert gone.value.status_code == 404
        assert gateways.log == ["teardown: removing", "teardown: removed"]
    finally:
        await _settle(gateways, *(t for t in (down, push) if t is not None))


async def test_a_teardown_waits_for_a_one_side_push(tunnel, gateways):
    push = asyncio.create_task(_push_side(tunnel, gateways))
    down: asyncio.Task | None = None
    try:
        await asyncio.wait_for(gateways.holding.wait(), 10)
        gateways.holding.clear()
        down = asyncio.create_task(_teardown(tunnel))
        await asyncio.sleep(SETTLE)

        assert gateways.log == ["push: pushing"]

        gateways.hold.set()
        await asyncio.wait_for(push, 10)
        await asyncio.wait_for(down, 10)
        assert gateways.log == [
            "push: pushing",
            "push: pushed",
            "teardown: removing",
            "teardown: removed",
        ]
    finally:
        await _settle(gateways, *(t for t in (push, down) if t is not None))
    async with CelerySessionLocal() as db:
        assert await db.get(SiteToSiteTunnel, tunnel) is None


async def test_a_teardown_waits_for_the_first_push_of_a_tunnel_just_committed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a tunnel with a gateway is committed before its first
    push, and was then pushed without the row lock a teardown takes. A
    teardown that found it removed nothing from the gateways and deleted the record,
    and the push went on: the gateways held a tunnel FreeSDN no longer knew. The
    request that creates it holds it until it commits."""
    from app.models.devices import Device
    from app.models.vpn import VPNTunnelTemplate

    org, site_a, site_b = uuid4(), uuid4(), uuid4()
    dev_a, dev_b, template_id = uuid4(), uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org, name="Tunnel create", slug="create-" + org.hex))
        await db.flush()
        for site in (site_a, site_b):
            db.add(
                Site(id=site, name=f"s-{site.hex[:6]}", slug="c-" + site.hex, organization_id=org)
            )
        await db.flush()
        for device, site in ((dev_a, site_a), (dev_b, site_b)):
            db.add(
                Device(
                    id=device,
                    name=f"gw-{device.hex[:6]}",
                    site_id=site,
                    device_type="firewall",
                    external_id=f"gateway:{uuid4()}",
                    status="online",
                )
            )
        db.add(
            VPNTunnelTemplate(
                id=template_id,
                organization_id=org,
                name="ipsec",
                vpn_type="ipsec",
                topology="point_to_point",
                config_template={},
            )
        )
        await db.commit()
    monkeypatch.setattr(ep, "_org_id", lambda _user: org)
    monkeypatch.setattr(ep, "_assert_tunnel_sites", lambda *_a, **_k: None)

    log: list[str] = []
    hold, holding = asyncio.Event(), asyncio.Event()
    made: list[object] = []

    async def _push(_svc: object, tunnel: SiteToSiteTunnel, **_kw: object) -> bool:
        made.append(tunnel.id)
        log.append("create: pushing")
        holding.set()
        await hold.wait()
        log.append("create: pushed")
        return True

    async def _remove(_svc: object, _tunnel: object, **_kw: object) -> bool:
        log.append("teardown: removed")
        return True

    monkeypatch.setattr(VPNOrchestrationService, "_push_to_gateways", _push)
    monkeypatch.setattr(VPNOrchestrationService, "_remove_from_gateways", _remove)

    async def _create() -> None:
        async with CelerySessionLocal() as db:
            await VPNOrchestrationService(db).create_tunnel(
                org,
                template_id,
                site_a,
                site_b,
                gateway_a_device_id=dev_a,
                gateway_b_device_id=dev_b,
            )
            await db.commit()

    up = asyncio.create_task(_create())
    down: asyncio.Task | None = None
    try:
        await asyncio.wait_for(holding.wait(), 10)
        down = asyncio.create_task(_teardown(made[0]))
        await asyncio.sleep(SETTLE)

        # The create holds the tunnel it committed: the teardown has done nothing.
        assert log == ["create: pushing"]

        hold.set()
        await asyncio.wait_for(up, 10)
        await asyncio.wait_for(down, 10)
        assert log == ["create: pushing", "create: pushed", "teardown: removed"]
    finally:
        hold.set()
        tasks = [t for t in (up, down) if t is not None]
        _, pending = await asyncio.wait(tasks, timeout=10)
        for task in pending:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(SiteToSiteTunnel).where(SiteToSiteTunnel.organization_id == org)
            )
            await db.execute(delete(VPNTunnelTemplate).where(VPNTunnelTemplate.id == template_id))
            await db.execute(delete(Device).where(Device.id.in_([dev_a, dev_b])))
            await db.execute(delete(Site).where(Site.id.in_([site_a, site_b])))
            await db.execute(delete(Organization).where(Organization.id == org))
            await db.commit()
