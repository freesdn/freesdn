# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
A direct write's ledger row is written in its own transaction.

The staging chokepoint commits twice: the ``applying`` row before the device is
contacted, the result after. On the request's own session those commits would
also commit whatever the request had changed so far, before the device
accepted the write; a refused write would then leave a local change in place
that used to be rolled back with the request. So write_through_staging records
in a session of its own.

The rest of the suite joins the record to the test transaction
(tests/conftest.py); this test runs the production path, on committed rows it
removes afterwards.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.runtime_flags as rf
import app.services.device_writes as device_writes
from app.adapters.omada.adapter import OmadaAdapter
from app.api.v1.endpoints import access_points
from app.core import transaction_keepalive
from app.core.dependencies import CurrentUser
from app.db.models import Controller
from app.db.session import celery_session_factory
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.models.staging import AdapterPendingChange
from app.services.adapter_factory import build_adapter_for_controller
from tests.services.test_writes_reach_the_devices_own_site import _Sites


async def test_a_refused_write_does_not_commit_the_requests_own_changes(monkeypatch) -> None:
    monkeypatch.setattr(device_writes, "ledger_session_factory", None)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)

    org_id, other_org = uuid4(), uuid4()
    async with celery_session_factory() as setup:
        setup.add(Organization(id=org_id, name="ledger-own-tx", slug=uuid4().hex))
        await setup.flush()
        site = Site(name="s", slug=uuid4().hex, organization_id=org_id)
        setup.add(site)
        await setup.flush()
        ctrl = Controller(
            name="c", site_id=site.id, controller_type="omada", host="127.0.0.1", port=443
        )
        setup.add(ctrl)
        await setup.commit()
        ctrl_id, site_id = ctrl.id, site.id

    class _Refused(RuntimeError):
        pass

    async def _perform() -> None:
        raise _Refused("device said no")

    try:
        async with celery_session_factory() as request:
            # The request changed something before writing to the device.
            request.add(Organization(id=other_org, name="uncommitted", slug=uuid4().hex))
            await request.flush()
            with pytest.raises(_Refused):
                await device_writes.write_through_staging(
                    request,
                    organization_id=org_id,
                    controller_id=ctrl_id,
                    site_id=site_id,
                    feature="test.own_transaction",
                    operation="update",
                    payload={},
                    perform=_perform,
                    force=True,
                    actor_id=None,
                )
            await request.rollback()

        async with celery_session_factory() as check:
            assert await check.get(Organization, other_org) is None
            rows = (
                await check.execute(
                    select(AdapterPendingChange).where(
                        AdapterPendingChange.organization_id == org_id
                    )
                )
            ).scalars().all()
            assert [(r.feature, r.status) for r in rows] == [
                ("direct.test.own_transaction", "failed")
            ]
    finally:
        async with celery_session_factory() as cleanup:
            await cleanup.execute(delete(Organization).where(Organization.id.in_([org_id, other_org])))
            await cleanup.commit()


async def test_the_site_a_device_was_found_in_outlives_its_request(monkeypatch) -> None:
    """E629: "FreeSDN knows the site now: try again". The request's own changes went with
    the 409, the site among them, and every further try was refused as well. A request that
    holds the device's row does not wait for itself."""
    monkeypatch.setattr(device_writes, "ledger_session_factory", None)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    org_id, mac = uuid4(), "02:00:00:AB:CD:01"
    async with celery_session_factory() as setup:
        setup.add(Organization(id=org_id, name="site-own-tx", slug=uuid4().hex))
        await setup.flush()
        site = Site(name="s", slug=uuid4().hex, organization_id=org_id)
        setup.add(site)
        await setup.flush()
        ctrl = Controller(
            name="c",
            site_id=site.id,
            controller_type="omada",
            host="192.0.2.1",
            port=443,
            config={"username": "u", "password": "p"},
        )
        setup.add(ctrl)
        await setup.flush()
        device = Device(
            name="ap",
            site_id=site.id,
            controller_id=ctrl.id,
            device_type="access_point",
            mac_address=mac,
            status="online",
            device_metadata={"_omada_site_id": "site-1", "uptimeLong": 7},
        )
        setup.add(device)
        await setup.commit()
        device_id = device.id

    controller = _Sites(site_1=[], site_2=[mac])

    async def build(device: Device) -> OmadaAdapter:
        adapter = build_adapter_for_controller(device.controller, device)
        adapter._client = controller
        return adapter

    monkeypatch.setattr(access_points, "_get_adapter_for_device", build)
    user = CurrentUser(
        user=User(id=uuid4(), organization_id=org_id, role="org_admin", email="a@example.test"),
        permissions=["*"],
        scoped=False,
    )

    async def save(*, holds_the_row: bool = False) -> int:
        """The page's save, with the session as ``get_session`` ends it."""
        ssids = [access_points.SSIDOverrideIn(ssid_id="net-1", enabled=False)]
        async with celery_session_factory() as session:
            if holds_the_row:
                await session.execute(
                    select(Device.id).where(Device.id == device_id).with_for_update()
                )
            call = access_points.update_ap_ssid_overrides(
                str(device_id), ssids, session=session, _user=user
            )
            try:
                await asyncio.wait_for(call, 20)
            except HTTPException as refused:
                await session.rollback()
                return refused.status_code
            await session.commit()
            return 200

    async def stored() -> dict:
        async with celery_session_factory() as check:
            return (await check.get(Device, device_id)).device_metadata

    try:
        assert await save(holds_the_row=True) == 409
        assert await stored() == {"_omada_site_id": "site-1", "uptimeLong": 7}
        assert await save() == 409 and controller.written == []
        assert await stored() == {"_omada_site_id": "site-2", "uptimeLong": 7}
        assert await save() == 200
        assert [site for _name, site, _mac in controller.written] == ["site-2"]
    finally:
        async with celery_session_factory() as cleanup:
            await cleanup.execute(delete(Organization).where(Organization.id == org_id))
            await cleanup.commit()


async def test_a_guarded_load_keeps_both_transactions_of_its_write(monkeypatch) -> None:
    """E208: while an OPNsense load is watched and put back, the request's transaction and
    the ledger's sit idle. PgBouncer closes a client that does for five minutes (here the
    database does after 0.4 s), and what became of the change could not be recorded."""

    @contextlib.asynccontextmanager
    async def _impatient(_db: Any = None) -> AsyncIterator[Any]:
        async with celery_session_factory.kw["bind"].connect() as connection:
            await connection.execute(text("SET idle_in_transaction_session_timeout = '400ms'"))
            await connection.commit()
            async with AsyncSession(bind=connection, expire_on_commit=False) as session:
                yield session

    monkeypatch.setattr(device_writes, "ledger_session_factory", _impatient)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(transaction_keepalive, "KEEPALIVE_SECONDS", 0.1)
    org_id = uuid4()
    async with celery_session_factory() as setup:
        setup.add(Organization(id=org_id, name="long-guard", slug=uuid4().hex))
        await setup.flush()
        site = Site(name="s", slug=uuid4().hex, organization_id=org_id)
        setup.add(site)
        await setup.commit()
        site_id = site.id

    async def _load() -> dict[str, str]:
        # As ``OPNsenseClient._apply_with_own_guard``: it knows no session.
        async with transaction_keepalive.keep_alive():
            await asyncio.sleep(1.2)
        return {"status": "ok"}

    try:
        async with _impatient() as request:
            assert await request.get(Organization, org_id) is not None  # its transaction is open
            await device_writes.write_through_staging(
                request,
                organization_id=org_id,
                controller_id=None,
                site_id=site_id,
                feature="gateway.firewall_rule",
                operation="create",
                payload={"gateway_id": str(uuid4())},
                perform=_load,
                force=True,
                actor_id=None,
                slot_key="gateway:long-guard",
            )
            rows = (
                await request.execute(
                    select(AdapterPendingChange).where(
                        AdapterPendingChange.organization_id == org_id
                    )
                )
            ).scalars()
            assert [row.status for row in rows] == ["applied"]
    finally:
        async with celery_session_factory() as cleanup:
            await cleanup.execute(delete(Organization).where(Organization.id == org_id))
            await cleanup.commit()
