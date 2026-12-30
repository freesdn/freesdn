# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A firewall, phone, recorder or Proxmox node that goes offline or comes back sends
``device.status.changed`` (E1764).

The import that takes their status over into the device list told nobody. On the lab
server four firewalls and a phone went off and on all day and the event history held only
Proxmox hosts the 30-minute sweep had called offline, and never one that came back.

It must not flood either: once per device and import at most, and nothing at a restart or
at the first import after an upgrade.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, update

import app.core.events as events
import app.services.device_sync as device_sync
import app.tasks.sync as sync_tasks
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.modules.firewall.models import GatewayConnection
from app.modules.firewall.module import FirewallModule
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.hypervisor.module import HypervisorModule
from app.modules.voip.models import Phone
from app.modules.voip.module import VoIPModule
from app.services.device_status_events import TOLD_STATUS, tell_status_changes
from app.services.device_sync import DeviceSyncService


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    async def publish(event_type: str, **payload: Any) -> None:
        out.append({"event_type": event_type, **payload})

    monkeypatch.setattr(events, "publish_device_event", publish)
    return out


@pytest.fixture
async def world(db_session: Any) -> Any:
    org = Organization(name="E1764", slug="e1764-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="E1764", slug="e1764-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    return SimpleNamespace(db=db_session, org=org, site=site)


async def _import(world: Any, module: Any, model: type) -> None:
    [source] = [s for s in module.get_device_sources() if s.model is model]
    await DeviceSyncService._sync_source_batch(
        world.db, source, {world.site.id}, world.site.id, {world.site.id: world.org.id}
    )
    await world.db.flush()


async def _firewall(world: Any) -> GatewayConnection:
    gateway = GatewayConnection(
        org_id=world.org.id,
        site_id=world.site.id,
        name="Edge firewall",
        vendor="opnsense",
        host="192.0.2.1",
        is_online=True,
        last_seen_at=datetime.now(UTC),
    )
    world.db.add(gateway)
    await world.db.flush()
    await _import(world, FirewallModule(), GatewayConnection)
    return gateway


async def _device(world: Any, external_id: str) -> Any:
    return (
        await world.db.execute(
            select(Device.id, Device.name, Device.status, Device.discovery_data).where(
                Device.external_id == external_id
            )
        )
    ).one()


class _Same:
    """``AsyncSessionLocal()`` that hands out the test's own session."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def __call__(self) -> Any:
        return self

    async def __aenter__(self) -> Any:
        return self.db

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


async def _seen(world: Any, gateway: GatewayConnection, online: bool) -> int:
    """The firewall's poll said this, and the import ran: how many events it sent."""
    gateway.is_online = online
    await world.db.flush()
    await _import(world, FirewallModule(), GatewayConnection)
    return await tell_status_changes(world.db)


async def test_a_firewall_that_goes_and_comes_back_is_told_each_time(world, sent) -> None:
    gateway = await _firewall(world)
    assert await _seen(world, gateway, True) == 0  # a new device: nothing changed
    device = await _device(world, f"gateway:{gateway.id}")

    assert [await _seen(world, gateway, online) for online in (False, False, True, True)] == [
        *(1, 0),
        *(1, 0),
    ]
    assert [(e["data"]["old_status"], e["data"]["new_status"]) for e in sent] == [
        ("online", "offline"),
        ("offline", "online"),
    ]
    assert sent[0] == {
        "event_type": "device.status.changed",
        "device_id": str(device.id),
        "data": {
            "name": "Edge firewall",
            "old_status": "online",
            "new_status": "offline",
            "reason": "module_report",
        },
        "device_type": "firewall",
        "controller_id": None,
        "site_id": str(world.site.id),
        "organization_id": str(world.org.id),
    }


async def test_a_firewall_that_flaps_between_two_imports_is_told_once_at_most(world, sent) -> None:
    gateway = await _firewall(world)
    await _seen(world, gateway, True)
    for online in (False, True) * 10:
        gateway.is_online = online
        await world.db.flush()
        await _import(world, FirewallModule(), GatewayConnection)  # an edit, a start
    assert await tell_status_changes(world.db) == 0
    for online in (False, True) * 10 + (False,):
        gateway.is_online = online
        await world.db.flush()
        await _import(world, FirewallModule(), GatewayConnection)
    assert await tell_status_changes(world.db) == 1
    assert sent[0]["data"]["new_status"] == "offline"


async def test_the_first_import_after_an_upgrade_tells_nothing(world, sent) -> None:
    """A device row from an older version has no told status, and may differ from what
    its module says now."""
    gateways = [await _firewall(world) for _ in range(3)]
    await _import(world, FirewallModule(), GatewayConnection)
    await world.db.execute(
        update(Device)
        .where(Device.external_id.in_([f"gateway:{g.id}" for g in gateways]))
        .values(status="offline", discovery_data={})
    )
    assert await _seen(world, gateways[0], True) == 0
    assert await _seen(world, gateways[0], False) == 1  # and a change after it is told
    assert [e["data"]["new_status"] for e in sent] == ["offline"]


async def test_unknown_is_not_told_and_the_way_back_only_when_it_changed(world, sent) -> None:
    gateway = await _firewall(world)
    await _seen(world, gateway, True)
    device = await _device(world, f"gateway:{gateway.id}")
    mine = update(Device).where(Device.id == device.id)

    for status, count in (("unknown", 0), ("online", 0), ("unknown", 0), ("offline", 1)):
        await world.db.execute(mine.values(status=status))
        assert await tell_status_changes(world.db) == count, status
    assert (sent[0]["data"]["old_status"], sent[0]["data"]["new_status"]) == ("online", "offline")


async def test_it_carries_the_name_the_operator_gave(world, sent) -> None:
    gateway = await _firewall(world)
    await _seen(world, gateway, True)
    device = await _device(world, f"gateway:{gateway.id}")
    await world.db.execute(update(Device).where(Device.id == device.id).values(name="Head office"))
    assert await _seen(world, gateway, False) == 1
    assert sent[0]["data"]["name"] == "Head office"


async def test_a_device_that_was_deleted_starts_over_without_an_event(world, sent) -> None:
    gateway = await _firewall(world)
    await _seen(world, gateway, True)
    device = await _device(world, f"gateway:{gateway.id}")
    await world.db.execute(
        update(Device)
        .where(Device.id == device.id)
        .values(deleted_at=datetime.now(UTC), status="offline")
    )
    assert await tell_status_changes(world.db) == 0
    assert await _seen(world, gateway, False) == 0  # back, and told "online" before it went
    assert await _seen(world, gateway, True) == 1


async def _node(world: Any, last_seen: datetime) -> ProxmoxNode:
    controller = Controller(
        site_id=world.site.id, name="pve", controller_type="proxmox", host="192.0.2.2", port=8006
    )
    world.db.add(controller)
    await world.db.flush()
    node = ProxmoxNode(
        controller_id=controller.id,
        site_id=world.site.id,
        node_name="pve1",
        status="online",
        last_seen=last_seen,
    )
    world.db.add(node)
    await world.db.flush()
    await _import(world, HypervisorModule(), ProxmoxNode)
    return node


async def test_what_the_stale_sweep_told_is_not_told_again(world, sent, monkeypatch) -> None:
    """A node gone from its cluster keeps its stored "online"; its device is swept offline
    and stays it (B27). The sweep tells that, and the import only that it came back."""
    node = await _node(world, datetime.now(UTC))
    assert await tell_status_changes(world.db) == 0
    device = await _device(world, f"pve:{node.id}")
    long_ago = datetime.now(UTC) - timedelta(hours=2)
    await world.db.execute(update(Device).where(Device.id == device.id).values(last_seen=long_ago))
    node.last_seen = long_ago
    await world.db.flush()

    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _Same(world.db))
    monkeypatch.setattr(sync_tasks, "publish_device_event", events.publish_device_event)
    await sync_tasks._mark_stale_devices_offline()
    assert [e["data"]["reason"] for e in sent if e["device_id"] == str(device.id)] == ["stale"]
    sent.clear()

    await _import(world, HypervisorModule(), ProxmoxNode)
    assert await tell_status_changes(world.db) == 0
    node.last_seen = datetime.now(UTC)
    await world.db.flush()
    await _import(world, HypervisorModule(), ProxmoxNode)
    assert await tell_status_changes(world.db) == 1
    assert (sent[0]["data"]["old_status"], sent[0]["data"]["new_status"]) == ("offline", "online")
    assert sent[0]["controller_id"] == str(node.controller_id)


async def test_a_device_no_import_writes_is_left_to_its_controller(
    world, sent, monkeypatch
) -> None:
    """A switch: the status pass of its controller tells its changes."""
    switch = Device(
        site_id=world.site.id,
        name="Switch",
        device_type="switch",
        external_id="aa-bb",
        status="online",
        last_seen=datetime.now(UTC) - timedelta(hours=2),
        discovery_data={"port": 1},
    )
    controller = Controller(
        site_id=world.site.id, name="omada", controller_type="omada", host="192.0.2.4", port=8043
    )
    world.db.add(controller)
    await world.db.flush()
    switch.controller_id = controller.id
    world.db.add(switch)
    await world.db.flush()
    assert await tell_status_changes(world.db) == 0

    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _Same(world.db))
    monkeypatch.setattr(sync_tasks, "publish_device_event", events.publish_device_event)
    await sync_tasks._mark_stale_devices_offline()
    assert [e["device_id"] for e in sent].count(str(switch.id)) == 1
    await world.db.refresh(switch)
    assert (switch.status, switch.discovery_data) == ("offline", {"port": 1})


async def test_what_a_controllers_status_pass_told_is_not_told_again(
    world, sent, monkeypatch
) -> None:
    """The controller discovery keeps the name its controller gave as an import does
    (``source_name``), so every switch and access point was taken for an imported one: its
    status pass told a change, and the next import told it a second time."""
    controller = Controller(
        site_id=world.site.id, name="omada", controller_type="omada", host="192.0.2.4", port=8043
    )
    world.db.add(controller)
    await world.db.flush()
    switch = Device(
        site_id=world.site.id,
        controller_id=controller.id,
        name="Switch",
        device_type="switch",
        status="online",
        last_seen=datetime.now(UTC),
    )
    device_sync.apply_source_name(switch, "Switch")
    world.db.add(switch)
    await world.db.flush()
    before = dict(switch.discovery_data)
    assert await tell_status_changes(world.db) == 0

    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _Same(world.db))
    monkeypatch.setattr(sync_tasks, "publish_device_event", events.publish_device_event)
    for status in ("offline", "online"):
        sent.clear()
        await sync_tasks._write_device_statuses({switch.id: {"status": status}})
        await tell_status_changes(world.db)
        assert [(e["data"]["new_status"], e["data"].get("reason")) for e in sent] == [
            (status, None)
        ]
    await world.db.refresh(switch)
    assert switch.discovery_data == before


async def test_one_that_cannot_be_sent_does_not_stop_the_next_nor_repeat(
    world, monkeypatch
) -> None:
    gateways = [await _firewall(world) for _ in range(2)]
    await _seen(world, gateways[0], True)
    tried: list[str] = []

    async def publish(_event_type: str, *, device_id: str, **_payload: Any) -> None:
        tried.append(device_id)
        if len(tried) == 1:
            raise ConnectionError

    monkeypatch.setattr(events, "publish_device_event", publish)
    gateways[1].is_online = False
    assert await _seen(world, gateways[0], False) == 1
    assert len(set(tried)) == 2
    assert await tell_status_changes(world.db) == 0
    assert len(tried) == 2


async def test_a_phone_and_a_plugins_device_too(world, sent) -> None:
    phone = Phone(
        name="Desk 1",
        site_id=world.site.id,
        mac_address="00:0B:82:00:17:64",
        ip_address="192.0.2.3",
        status="online",
    )
    world.db.add(phone)
    fields = {
        "external_id": "plugin.lab:" + uuid4().hex,
        "name": "Sensor",
        "device_type": "sensor",
        "site_id": world.site.id,
        "within": [world.site.id],
    }
    counts = []
    for phone_status, status in (
        ("online", "online"),
        ("registered", "online"),  # online in other words
        ("offline", "offline"),
    ):
        phone.status = phone_status
        await world.db.flush()
        await _import(world, VoIPModule(), Phone)
        await DeviceSyncService.upsert_single(world.db, status=status, **fields)
        counts.append(await tell_status_changes(world.db))
    assert counts == [0, 0, 2]
    assert {(e["device_type"], e["data"]["new_status"]) for e in sent} == {
        ("voip_phone", "offline"),
        ("sensor", "offline"),
    }


@pytest.mark.parametrize(("run", "sends"), [("all", 1), ("one module", 0)])
async def test_only_the_regular_import_sends_and_after_its_commit(
    world, sent, monkeypatch, run, sends
) -> None:
    """The order counts: a change sent before a commit that fails was never made."""
    gateway = await _firewall(world)
    await _seen(world, gateway, True)
    order: list[str] = []
    commit = world.db.commit

    async def committed() -> None:
        order.append("commit")
        await commit()

    async def imports(_session: Any, *_module: str) -> dict[str, Any]:
        gateway.is_online = False
        await world.db.flush()
        await _import(world, FirewallModule(), GatewayConnection)
        return {"success": True}

    async def publish(_event_type: str, **_payload: Any) -> None:
        order.append("event")

    async def nothing(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(world.db, "commit", committed)
    monkeypatch.setattr(events, "publish_device_event", publish)
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _Same(world.db))
    monkeypatch.setattr(sync_tasks, "_ensure_modules_loaded", nothing)
    monkeypatch.setattr(device_sync.DeviceSyncService, "sync_all", staticmethod(imports))
    monkeypatch.setattr(device_sync.DeviceSyncService, "sync_module", staticmethod(imports))
    monkeypatch.setattr(
        "app.services.firmware.PersistentFirmwareService.check_updates", staticmethod(nothing)
    )
    done = await (
        sync_tasks._sync_module_devices()
        if run == "all"
        else sync_tasks._sync_module_incremental("firewall")
    )
    assert done["success"] is True
    assert order.count("event") == sends
    assert order[0] == "commit"
    device = await _device(world, f"gateway:{gateway.id}")
    assert device.discovery_data[TOLD_STATUS] == ("offline" if sends else "online")


async def test_a_phone_that_is_a_controller_too_is_told_by_one_of_the_two(
    world, sent, monkeypatch
) -> None:
    """The controller's status pass tells a change itself; the import of the phone system's
    phones told it again (late review of E1764)."""
    phone = Phone(
        name="Desk 1",
        site_id=world.site.id,
        mac_address="00:0B:82:00:17:65",
        ip_address="192.0.2.3",
        status="online",
    )
    controller = Controller(
        site_id=world.site.id, name="gs", controller_type="grandstream", host="192.0.2.3", port=443
    )
    world.db.add_all([phone, controller])
    await world.db.flush()
    await _import(world, VoIPModule(), Phone)
    await tell_status_changes(world.db)
    device = await _device(world, f"voip_phone:{phone.id}")
    await world.db.execute(
        update(Device).where(Device.id == device.id).values(controller_id=controller.id)
    )
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _Same(world.db))
    monkeypatch.setattr(sync_tasks, "publish_device_event", events.publish_device_event)

    for status in ("offline", "online"):
        await sync_tasks._write_device_statuses({device.id: {"status": status}})
        phone.status = status
        await world.db.flush()
        await _import(world, VoIPModule(), Phone)
        assert await tell_status_changes(world.db) == 0

    assert [e["data"]["new_status"] for e in sent] == ["offline", "online"]
