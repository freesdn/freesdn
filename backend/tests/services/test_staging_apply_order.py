# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Queued changes to one object reach the device in the order they were made.

Two edits of one object applied newest first leave the older values on the device.
A Pending Changes drawer left open across the 26.12.0 upgrade still applied newest
first, and "Apply all" reads only the latest 500 rows, so the order cannot rest on
the page. ``apply_change`` refuses a queued change while an older change to the same
object (controller, feature, target, vendor site, and the node, guest or port the
target belongs to) is pending or being applied; the refused change stays pending.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_staging import AdapterStagingService

_T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)


@pytest_asyncio.fixture
async def scope(db_session):
    org = Organization(name="apply-order", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="unifi", host="127.0.0.1", port=443
    )
    other = Controller(
        name="d", site_id=site.id, controller_type="unifi", host="127.0.0.2", port=443
    )
    db_session.add_all([ctrl, other])
    await db_session.commit()
    return SimpleNamespace(org=org, site=site, ctrl=ctrl, other=other)


async def _row(db_session, scope, minutes: int, **over: Any) -> AdapterPendingChange:
    values: dict[str, Any] = {
        "organization_id": scope.org.id,
        "controller_id": scope.ctrl.id,
        "site_id": scope.site.id,
        "feature": "dns.override",
        "operation": "update",
        "target_id": "host-1",
        "payload": {"value": minutes},
        "status": "pending",
        "created_at": _T0 + timedelta(minutes=minutes),
    }
    values.update(over)
    row = AdapterPendingChange(**values)
    db_session.add(row)
    await db_session.commit()
    return row


class _Device:
    def __init__(self) -> None:
        self.writes: list[Any] = []

    async def __call__(self, change: AdapterPendingChange) -> dict[str, Any]:
        self.writes.append(change.payload["value"])
        return {"ok": True}


async def _apply(db_session, row: AdapterPendingChange, device: _Device) -> AdapterPendingChange:
    return await AdapterStagingService(db_session).apply_change(
        row.id, force=True, confirmed=True, applier=device
    )


async def _status(db_session, row: AdapterPendingChange) -> str:
    await db_session.refresh(row)
    return row.status


async def test_the_newer_change_waits_for_the_older_one(db_session, scope) -> None:
    older = await _row(db_session, scope, 1)
    newer = await _row(db_session, scope, 2)
    device = _Device()

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, newer, device)
    assert refused.value.status_code == 409
    assert "older change to the same dns.override (host-1)" in refused.value.detail
    assert "apply or discard it first" in refused.value.detail
    assert str(older.id) in refused.value.detail
    assert device.writes == []
    assert await _status(db_session, newer) == "pending"

    await _apply(db_session, older, device)
    await _apply(db_session, newer, device)
    assert device.writes == [1, 2]


async def test_a_discarded_or_finished_older_change_holds_nothing(db_session, scope) -> None:
    for status in ("discarded", "failed", "applied", "reconciliation_required"):
        await _row(db_session, scope, 1, status=status, target_id=f"host-{status}")
        newer = await _row(db_session, scope, 2, target_id=f"host-{status}")
        await _apply(db_session, newer, _Device())
        assert await _status(db_session, newer) == "applied", status


async def test_an_older_change_being_applied_holds_the_newer_one(db_session, scope) -> None:
    await _row(db_session, scope, 1, status="applying")
    newer = await _row(db_session, scope, 2)
    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, newer, _Device())
    assert refused.value.status_code == 409
    assert "is being applied now" in refused.value.detail
    assert await _status(db_session, newer) == "pending"


@pytest.mark.parametrize(
    "other",
    [
        {"target_id": "host-2"},
        {"feature": "dns.domain_override"},
        {"controller": "other"},
        {"omada_site_id": "site-b"},
    ],
)
async def test_another_object_holds_nothing(db_session, scope, other: dict[str, Any]) -> None:
    over = dict(other)
    if over.pop("controller", None):
        over["controller_id"] = scope.other.id
    await _row(db_session, scope, 1, **over)
    newer = await _row(db_session, scope, 2)
    await _apply(db_session, newer, _Device())
    assert await _status(db_session, newer) == "applied"


#: (feature, operation, target, the payload key that completes it, two values of it)
_WITHIN = [
    ("proxmox.node.service_action", "create", "corosync", "node", "pve1", "pve2"),
    ("proxmox.snapshot.create", "create", "before-update", "vmid", 100, 101),
    ("proxmox.snapshot.delete", "delete", "before-update", "vmid", 100, 101),
    ("proxmox.snapshot.rollback", "create", "before-update", "vmid", 100, 101),
    ("switch.port.enabled", "update", "aa:bb:cc:00:00:01", "port_index", 1, 2),
    ("switch.port.poe", "update", "aa:bb:cc:00:00:01", "port_index", 1, 2),
    ("switch.port.bounce", "update", "aa:bb:cc:00:00:01", "port_index", 1, 2),
    ("unifi.clients.block", "update", "aa:bb:cc:00:00:02", "site", "default", "branch"),
    ("unifi.devices.set_port_poe", "update", "aa:bb:cc:00:00:01", "port_idx", 1, 2),
    ("unifi.radios.update", "update", "aa:bb:cc:00:00:03", "radio", "ng", "na"),
    ("unifi.switch.port_profile", "update", "aa:bb:cc:00:00:01", "port_idx", 1, 2),
    ("pbx.inbound_route.delete", "delete", "15551234", "cidnum", "100", None),
]


@pytest.mark.parametrize(("feature", "operation", "target", "key", "one", "two"), _WITHIN)
async def test_the_same_target_elsewhere_is_another_object(
    db_session, scope, feature, operation, target, key, one, two
) -> None:
    """E573: a refused restart of corosync on pve1 waits, and held its start on pve2."""

    async def staged(minutes: int, parent: Any) -> AdapterPendingChange:
        return await _row(
            db_session,
            scope,
            minutes,
            feature=feature,
            operation=operation,
            target_id=target,
            payload={"value": minutes} if parent is None else {"value": minutes, key: parent},
        )

    await staged(1, one)
    newer = await staged(2, two)
    service = AdapterStagingService(db_session)
    await service._refuse_out_of_order(newer)

    # On the same node, guest or port the older change still goes first.
    same = await staged(3, one)
    with pytest.raises(HTTPException) as refused:
        await service._refuse_out_of_order(same)
    assert refused.value.status_code == 409


@pytest.mark.parametrize(
    ("feature", "target", "older", "newer"),
    [
        # The FreePBX client takes cidnum when old_cidnum is not given.
        ("pbx.inbound_route.update", "15551234", {"old_cidnum": "100"}, {"cidnum": "100"}),
        # The Omada client takes a MAC address in both spellings.
        (
            "switch.port.vlan",
            "1",
            {"mac": "AA-BB-CC-00-00-01"},
            {"mac": "aa:bb:cc:00:00:01"},
        ),
        # The appliers read a port and a guest's id with int().
        ("unifi.switch.set_poe", "aa:bb:cc:00:00:01", {"port_idx": 5}, {"port_idx": 5.0}),
        ("unifi.switch.set_poe", "aa:bb:cc:00:00:01", {"port_idx": 5.0}, {"port_idx": 5}),
        ("unifi.switch.set_poe", "aa:bb:cc:00:00:01", {"port_idx": "05"}, {"port_idx": 5}),
        ("unifi.switch.set_poe", "aa:bb:cc:00:00:01", {"port_idx": 5}, {"port_idx": " 5"}),
        ("unifi.switch.set_poe", "aa:bb:cc:00:00:01", {"port_idx": 5}, {"port_idx": "5"}),
        ("unifi.switch.set_poe", "aa:bb:cc:00:00:01", {}, {"port_idx": 5}),
        ("switch.port.poe", "aa:bb:cc:00:00:01", {"port_index": "05"}, {"port_index": 5}),
        ("proxmox.snapshot.create", "before-update", {"vmid": "0100"}, {"vmid": 100}),
    ],
)
async def test_one_object_written_in_two_ways_still_waits(
    db_session, scope, feature, target, older, newer
) -> None:
    """E573: read as two objects, the newer change would pass the older one."""
    over = {"feature": feature, "target_id": target}
    await _row(db_session, scope, 1, payload={"value": 1, **older}, **over)
    row = await _row(db_session, scope, 2, payload={"value": 2, **newer}, **over)
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session)._refuse_out_of_order(row)
    assert refused.value.status_code == 409


async def test_a_start_on_one_node_does_not_wait_for_another(db_session, scope) -> None:
    """E573: the whole apply, with the restart of the other node still pending."""
    for minutes, node, action in ((1, "pve1", "restart"), (2, "pve2", "start")):
        row = await _row(
            db_session,
            scope,
            minutes,
            feature="proxmox.node.service_action",
            operation="create",
            target_id="corosync",
            payload={"value": minutes, "node": node, "action": action},
        )
    device = _Device()
    await _apply(db_session, row, device)
    assert device.writes == [2]
    assert await _status(db_session, row) == "applied"


async def test_a_guest_that_moved_is_the_same_object(db_session, scope) -> None:
    """A guest's id is unique in the cluster: its node says nothing about the object."""
    over = {"feature": "proxmox.vm.config", "target_id": "100"}
    await _row(db_session, scope, 1, payload={"value": 1, "node": "pve1"}, **over)
    newer = await _row(db_session, scope, 2, payload={"value": 2, "node": "pve2"}, **over)
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session)._refuse_out_of_order(newer)
    assert refused.value.status_code == 409


async def test_the_same_vendor_site_is_the_same_object(db_session, scope) -> None:
    await _row(db_session, scope, 1, omada_site_id="site-a")
    newer = await _row(db_session, scope, 2, omada_site_id="site-a")
    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, newer, _Device())
    assert refused.value.status_code == 409


async def test_an_older_change_never_waits_for_a_newer_one(db_session, scope) -> None:
    older = await _row(db_session, scope, 1)
    await _row(db_session, scope, 2)
    device = _Device()
    await _apply(db_session, older, device)
    assert device.writes == [1]


async def test_changes_staged_together_are_not_ordered(db_session, scope) -> None:
    first = await _row(db_session, scope, 1)
    second = await _row(db_session, scope, 1)
    device = _Device()
    await _apply(db_session, second, device)
    await _apply(db_session, first, device)
    assert device.writes == [1, 1]


async def test_a_change_without_a_target_is_not_held(db_session, scope) -> None:
    await _row(db_session, scope, 1, operation="create", target_id=None)
    newer = await _row(db_session, scope, 2, operation="create", target_id=None)
    await _apply(db_session, newer, _Device())
    assert await _status(db_session, newer) == "applied"


async def test_a_direct_write_is_not_held(db_session, scope) -> None:
    # A write the request makes itself is never queued, so it is not ordered
    # against the queue (the drawer applies queued rows oldest first).
    await _row(db_session, scope, 1)
    calls: list[str] = []

    async def _perform() -> dict[str, Any]:
        calls.append("write")
        return {"ok": True}

    await AdapterStagingService(db_session).apply_now(
        organization_id=scope.org.id,
        controller_id=scope.ctrl.id,
        site_id=scope.site.id,
        feature="dns.override",
        operation="update",
        target_id="host-1",
        payload={"value": 3},
        perform=_perform,
        force=True,
        actor_id=None,
    )
    assert calls == ["write"]
