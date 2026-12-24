# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E943: refreshing a node's package list is a write to that node, and is recorded as one.

The route sent it to Proxmox straight from the request: no change, no audit record, and not in
the cluster's turn. The Updates tab gets the reply it always got.
"""

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.core import device_slot
from app.core.dependencies import get_current_active_user
from app.core.middleware import setup_exception_handlers
from app.core.site_access import current_user_var
from app.models.security_audit import AuditLogRecord
from app.modules.hypervisor import api
from app.modules.hypervisor.service import HypervisorService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService
from app.services.adapter_staging import AdapterStagingService
from tests.adapters.test_proxmox_write_outcomes import UPID
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows

FEATURE = "direct.hypervisor.node.apt_refresh"
SENT = "POST /nodes/pve1/apt/update"


@pytest.fixture
async def page(power, monkeypatch):
    """The module's routes; ``steps`` holds the turns taken and the writes sent, in order."""
    power.steps = []
    power.answer = httpx.Response(200, json={"data": UPID})

    async def dispatch(request):
        power.steps.append(f"{request.method} {request.url.path}")
        return power.answer

    async def take_turn(device, holder, **options):
        power.steps.append(holder)
        return await acquire(device, holder, **options)

    async def session():
        async with power.sessions() as db:
            yield db

    async def user():
        current_user_var.set(power.user)
        return power.user

    acquire = device_slot.acquire_write_turn
    power.handler = dispatch
    monkeypatch.setattr(device_slot, "acquire_write_turn", take_turn)
    monkeypatch.setattr(
        HypervisorService,
        "_get_adapter",
        staticmethod(GatewayProxmoxVmService._get_proxmox_adapter),
    )
    monkeypatch.setattr("app.adapters.proxmox.client._is_adapter_read_only", lambda: False)
    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    setup_exception_handlers(app)
    app.dependency_overrides[api.get_db] = session
    app.dependency_overrides[get_current_active_user] = user
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=f"http://test/hypervisor/controllers/{power.controller}",
    ) as client:
        power.client = client
        yield power


def _refused(status, reason):
    return httpx.Response(
        status, json={"data": None}, extensions={"reason_phrase": reason.encode()}
    )


async def _records(c):
    async with c.sessions() as db:
        found = await db.scalars(
            select(AuditLogRecord).where(AuditLogRecord.organization_id == c.org)
        )
        return [(record.action, record.actor_id) for record in found]


async def _refresh(c):
    return await c.client.post("/nodes/pve1/apt/refresh")


async def test_the_updates_tab_gets_the_reply_it_always_got(page):
    reply = await _refresh(page)
    assert (reply.status_code, reply.json()) == (200, {"upid": UPID})
    assert SENT in page.steps

    page.answer = _refused(403, "Permission check failed (/nodes/pve1, Sys.Modify)")
    reply = await _refresh(page)
    assert reply.status_code == 400
    assert "lacks Sys.Modify on /nodes/pve1" in reply.json()["error"]["message"]

    page.answer = _refused(500, "unable to start the task")
    reply = await _refresh(page)
    assert (reply.status_code, reply.json()["error"]["type"]) == (502, "outcome_unknown")


async def test_a_refresh_is_recorded_with_who_asked(page):
    assert (await _refresh(page)).status_code == 200
    (row,) = await rows(page)
    assert (row.feature, row.status, row.payload) == (FEATURE, "applied", {"node": "pve1"})
    assert await _records(page) == [(f"apply:{FEATURE}:create", str(page.user.id))]


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (_refused(403, "Permission check failed (/nodes/pve1, Sys.Modify)"), "failed"),
        (_refused(500, "unable to start the task"), "reconciliation_required"),
    ],
)
async def test_a_refresh_that_did_not_work_is_recorded_too(page, answer, status):
    page.answer = answer
    await _refresh(page)
    (row,) = await rows(page)
    assert (row.feature, row.status) == (FEATURE, status)


async def test_a_refresh_waits_for_the_clusters_turn(page):
    await _refresh(page)
    assert page.steps == [f"a change ({FEATURE})", SENT]


async def test_read_only_mode_refuses_a_refresh(page, monkeypatch):
    monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: True))
    monkeypatch.setattr("app.adapters.proxmox.client._is_adapter_read_only", lambda: True)
    assert (await _refresh(page)).status_code == 403
    assert SENT not in page.steps
