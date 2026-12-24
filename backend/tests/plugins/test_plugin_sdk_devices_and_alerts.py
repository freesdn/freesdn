# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A plugin's devices are stored (E400), and it finds, repeats and resolves its own
alerts (E401, E402, E421).

Real PostgreSQL, through the SDK classes a plugin uses.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select, update

from app.core.dependencies import CurrentUser
from app.core.site_access import current_user_var
from app.db.session import CelerySessionLocal
from app.models.alert_rules import Alert, AlertRule
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.models.security_audit import AuditLogRecord
from app.plugins.sdk import AlertSDK, DeviceSDK, bind_request_caller, reset_request_caller

PLUGIN = "sdk-probe"
PERMISSIONS = ["alerts.read", "alerts.write", "devices.read", "devices.register"]


@pytest_asyncio.fixture
async def world(db_session, monkeypatch: pytest.MonkeyPatch):
    async def _nothing(self, *_a, **_k) -> None:
        return None

    monkeypatch.setattr(AlertSDK, "_notify", _nothing)
    monkeypatch.setattr(AlertSDK, "_publish_fired", _nothing)
    orgs = [Organization(name=n, slug=uuid4().hex) for n in ("one", "two")]
    db_session.add_all(orgs)
    await db_session.flush()
    sites = [Site(name="s", slug=uuid4().hex, organization_id=o.id) for o in orgs]
    db_session.add_all(sites)
    await db_session.commit()
    return SimpleNamespace(
        db=db_session,
        org=orgs[0],
        site=sites[0],
        other_site=sites[1],
        alerts=AlertSDK(PLUGIN, PERMISSIONS, orgs[0].id, db_session),
        devices=DeviceSDK(PLUGIN, PERMISSIONS, orgs[0].id, db_session),
    )


def _device(w, number: int, **more) -> dict:
    return {
        "external_id": f"plugin.{PLUGIN}:{number}",
        "name": f"d{number}",
        "device_type": "switch",
        "site_id": w.site.id,
        **more,
    }


# ── E400 ─────────────────────────────────────────────────────────────────────


async def test_a_registered_device_is_committed_with_its_metadata() -> None:
    """E400: nothing committed it, so the plugin held the id of a device that was gone
    once its call ended, and its metadata was checked and dropped."""
    async with CelerySessionLocal() as db:
        org = Organization(name="register", slug=uuid4().hex)
        db.add(org)
        await db.flush()
        site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
        db.add(site)
        await db.commit()
        org_id, site_id = org.id, site.id
    try:
        async with CelerySessionLocal() as db:
            answer = await DeviceSDK(PLUGIN, PERMISSIONS, org_id, db).register_device(
                _device(SimpleNamespace(site=SimpleNamespace(id=site_id)), 1, metadata={"rack": 4})
            )
            # The call's session ends without a commit of its own.
        async with CelerySessionLocal() as db:
            stored = (
                await db.execute(select(Device).where(Device.site_id == site_id))
            ).scalar_one()
        assert str(stored.id) == str(answer["id"])
        assert stored.device_metadata["rack"] == 4
    finally:
        async with CelerySessionLocal() as db:
            for model, key in ((Site, site_id), (Organization, org_id)):
                row = await db.get(model, key)
                if row is not None:
                    await db.delete(row)
                    await db.flush()
            await db.commit()


async def test_a_full_plugin_can_still_update_its_devices(world) -> None:
    """E400: at 1,000 devices every update of one was refused too, and the devices of
    another organization filled this one's room."""
    w = world
    w.db.add_all(
        Device(
            name=f"d{i}",
            site_id=(w.site if i < 1000 else w.other_site).id,
            device_type="switch",
            external_id=f"plugin.{PLUGIN}:{i}",
            status="online",
        )
        for i in range(1005)
    )
    await w.db.commit()
    await w.devices.register_device(_device(w, 7, model="X-7", status="offline"))
    stored = await w.db.execute(
        select(Device.model, Device.status).where(
            Device.external_id == f"plugin.{PLUGIN}:7", Device.site_id == w.site.id
        )
    )
    assert stored.all() == [("X-7", "offline")]
    with pytest.raises(PermissionError, match="device limit"):
        await w.devices.register_device(_device(w, 5000))


async def test_the_devices_of_another_organization_take_no_room(world) -> None:
    w = world
    w.db.add_all(
        Device(
            name=f"d{i}",
            site_id=w.other_site.id,
            device_type="switch",
            external_id=f"plugin.{PLUGIN}:{i}",
            status="online",
        )
        for i in range(1000)
    )
    await w.db.commit()
    assert (await w.devices.register_device(_device(w, 5000)))["id"]


async def _stored(w, number: int) -> tuple:
    row = await w.db.execute(
        select(Device.site_id, Device.name, Device.status, Device.device_metadata).where(
            Device.external_id == f"plugin.{PLUGIN}:{number}"
        )
    )
    return tuple(row.one())


async def test_a_device_of_another_organization_is_not_taken_over(world) -> None:
    """An external_id is unique over all organizations, so the same plugin in a second one
    moved the first one's device to its own site with one call."""
    w = world
    theirs = DeviceSDK(PLUGIN, PERMISSIONS, w.other_site.organization_id, w.db)
    await theirs.register_device(_device(w, 1, site_id=w.other_site.id, metadata={"rack": 4}))
    before = await _stored(w, 1)
    with pytest.raises(PermissionError, match="already in use by another device"):
        await w.devices.register_device(_device(w, 1, name="mine", metadata={"rack": 9}))
    assert await _stored(w, 1) == before
    # Its own organization still updates it.
    await theirs.register_device(_device(w, 1, site_id=w.other_site.id, name="renamed"))
    assert (await _stored(w, 1))[:2] == (w.other_site.id, "renamed")


async def test_a_site_limited_caller_does_not_take_a_device_of_another_site(world) -> None:
    w = world
    mine = Site(name="mine", slug=uuid4().hex, organization_id=w.org.id)
    w.db.add(mine)
    await w.db.commit()
    await w.devices.register_device(_device(w, 1))
    before = await _stored(w, 1)

    person = User(id=uuid4(), email="s@example.com", organization_id=w.org.id, role="site_admin")
    limited = CurrentUser(user=person, permissions=["*"], accessible_site_ids={mine.id})
    token = current_user_var.set(limited)
    try:
        with pytest.raises(PermissionError, match="already in use by another device"):
            await w.devices.register_device(_device(w, 1, site_id=mine.id))
        assert await _stored(w, 1) == before
        await w.devices.register_device(_device(w, 2, site_id=mine.id))
    finally:
        current_user_var.reset(token)
    # Who may change both sites moves it, also out of a site that was deleted meanwhile.
    w.site.deleted_at = datetime.now(UTC)
    await w.db.commit()
    await w.devices.register_device(_device(w, 1, site_id=mine.id))
    assert (await _stored(w, 1))[0] == mine.id


async def test_a_device_out_of_reach_reads_as_an_unknown_one(world) -> None:
    """E1040: a person limited to other sites was told apart by the text of the refusal which
    device ids exist in the organization."""
    w = world
    device = await w.devices.register_device(_device(w, 1))
    person = User(id=uuid4(), email="s@example.com", organization_id=w.org.id, role="site_admin")
    limited = CurrentUser(user=person, permissions=["*"], accessible_site_ids={uuid4()})
    user, caller = current_user_var.set(limited), bind_request_caller(limited)
    try:
        with pytest.raises(PermissionError) as unknown:
            await w.alerts.create("t", "m", device_id=uuid4())
        with pytest.raises(HTTPException) as out_of_reach:
            await w.alerts.create("t", "m", device_id=UUID(str(device["id"])))
    finally:
        reset_request_caller(caller)
        current_user_var.reset(user)
    refused = out_of_reach.value
    assert (refused.status_code, refused.detail) == (404, str(unknown.value))


# ── E401, E402, E421 ─────────────────────────────────────────────────────────


async def _other_alerts(w, count: int) -> None:
    """Alerts of another rule: older ones, resolved, as an estate collects them."""
    rule = AlertRule(organization_id=w.org.id, name="other", rule_type="custom", severity="info")
    w.db.add(rule)
    await w.db.flush()
    w.db.add_all(
        Alert(
            organization_id=w.org.id,
            rule_id=rule.id,
            severity="info",
            title=f"other {i}",
            message="m",
            status="firing" if i % 2 else "resolved",
            fired_at=datetime.now(UTC) + timedelta(minutes=i),
            fingerprint=uuid4().hex,
        )
        for i in range(count)
    )
    await w.db.commit()


@pytest.mark.parametrize("asked", [{}, {"status": "firing"}, {"status": "open"}])
async def test_a_plugin_finds_its_own_open_alert_among_many(world, asked) -> None:
    """E401: the list had no order, so past its limit the plugin's own alert was not in
    it, and the plugin raised it again or never resolved it."""
    w = world
    await w.alerts.create("Drift found", "m", severity="warning")
    await _other_alerts(w, 30)
    listed = await w.alerts.list(limit=5, **asked)
    assert listed[0]["title"] == "Drift found"
    assert len(listed) == 5
    # The others follow, newest first.
    numbers = [int(a["title"].split()[1]) for a in listed[1:]]
    assert numbers == sorted(numbers, reverse=True)
    assert numbers[0] >= 28


@pytest.mark.parametrize("age", [timedelta(minutes=5), timedelta(hours=6), timedelta(days=40)])
@pytest.mark.parametrize("status", ["firing", "acknowledged"])
async def test_an_open_alert_is_the_same_incident_at_any_age(world, age, status) -> None:
    """E402: after an hour it was not, so a plugin that scans every six hours raised a
    new alert, and a notification, at every scan of one lasting condition."""
    w = world
    first = await w.alerts.create("Backup failed", "m", severity="critical")
    await w.db.execute(
        update(Alert)
        .where(Alert.id == first["id"])
        .values(fired_at=datetime.now(UTC) - age, status=status)
    )
    await w.db.commit()
    await w.alerts.create("Backup failed", "m", severity="critical")
    rows = (
        await w.db.execute(
            select(Alert.id, Alert.occurrence_count).where(Alert.organization_id == w.org.id)
        )
    ).all()
    assert [(str(r.id), r.occurrence_count) for r in rows] == [(str(first["id"]), 2)]


async def test_a_resolved_alert_that_comes_back_is_a_new_one(world) -> None:
    w = world
    first = await w.alerts.create("Backup failed", "m", severity="critical")
    await w.db.execute(update(Alert).where(Alert.id == first["id"]).values(status="resolved"))
    await w.db.commit()
    again = await w.alerts.create("Backup failed", "m", severity="critical")
    assert str(again["id"]) != str(first["id"])


async def test_the_shipped_plugins_find_an_acknowledged_alert(world, monkeypatch) -> None:
    """E421: five shipped plugins look for ``status="firing"`` to resolve what ended. An
    alert someone had acknowledged stayed open for good."""
    w = world

    async def _delivered(self) -> None:
        return None

    monkeypatch.setattr("app.services.alert_rules.AlertRuleService.deliver_resolutions", _delivered)
    mine = await w.alerts.create("Upstream unreachable", "m", severity="warning")
    await _other_alerts(w, 2)
    await w.db.execute(update(Alert).values(status="acknowledged"))
    await w.db.commit()
    found = await w.alerts.list(status="firing")
    # Its own only: somebody else's acknowledged alert is not firing.
    assert [str(a["id"]) for a in found] == [str(mine["id"])]
    await w.alerts.resolve(mine["id"])
    status = await w.db.scalar(
        select(Alert.status).where(Alert.id == mine["id"]).execution_options(populate_existing=True)
    )
    assert status == "resolved"
    assert await w.alerts.list(status="open") != []
    assert str(mine["id"]) not in {str(a["id"]) for a in await w.alerts.list(status="open")}


async def test_the_record_of_a_registered_device_names_its_site(world) -> None:
    """E1210: the audit record had neither organization nor site, so no page showed it."""
    w = world
    answer = await w.devices.register_device(_device(w, 1))
    record = (
        await w.db.scalars(
            select(AuditLogRecord).where(AuditLogRecord.resource_id == str(answer["id"]))
        )
    ).one()
    assert (record.organization_id, record.site_id) == (w.org.id, w.site.id)
    assert (record.actor_type, record.actor_name) == ("plugin", PLUGIN)
