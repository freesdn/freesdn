# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A bulk operation reaches the devices FreeSDN manages, and says which it left out.

E544: it asked for the lifecycle state "managed", which a device found by a controller
sync or adopted on the Discovery page never has. A reboot of a site skipped every switch
and access point and read "completed, 0 devices"; a reconciliation of it did nothing.
E552: a firmware version or file asked for was recorded and never installed.
Follow-up to E544: a reboot or a firmware update of a whole site reached its firewall and
its storage server too, so those have to be named one by one.

The route, the job and the database are real; only the device call and the broker are
stand-ins.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.adapters.base import OUTCOME_UNKNOWN, AdapterResult
from app.adapters.exceptions import (
    AdapterConnectionError,
    AdapterTimeoutError,
    DeviceOfflineError,
)
from app.api.v1.endpoints import enterprise
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.enterprise import (
    BulkOperation,
    BulkOperationStatus,
    DeviceGroup,
    DeviceGroupMembership,
    DeviceTag,
)
from app.schemas.enterprise import BulkOperationCreate
from app.tasks import bulk_operations as bulk
from app.tasks import reconciliation


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = Organization(name="Fleet", slug="fleet-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="HQ", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada", controller_type="omada", host="192.0.2.1", port=8043, site_id=site.id
    )
    db_session.add(ctrl)
    await db_session.commit()
    world = SimpleNamespace(
        db=db_session, org=org, site=site, ctrl=ctrl, sent=[], touched=[], outcome={}
    )

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    async def _run(
        _db: Any, device_id: UUID, *_args: Any, **_kwargs: Any
    ) -> None:  # the call to the device
        world.touched.append(device_id)
        if device_id in world.outcome:
            raise world.outcome[device_id]

    async def _nothing(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(bulk, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(reconciliation, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(enterprise, "_emit_bulk_op_event", _nothing)
    monkeypatch.setattr(
        bulk.execute_bulk_operation, "apply_async", lambda **message: world.sent.append(message)
    )
    world.device_call = _run
    return world


async def _device(w: Any, name: str, **fields: Any) -> Device:
    """A switch as a controller's sync stores it."""
    device = Device(
        **{
            "name": name,
            "device_type": "switch",
            "site_id": w.site.id,
            "controller_id": w.ctrl.id,
            "status": "online",
            **fields,
        }
    )
    w.db.add(device)
    await w.db.commit()
    return device


async def _user(w: Any, sites: set[UUID] | None = None, role: str = "org_admin") -> CurrentUser:
    name = uuid4().hex[:10]
    user = User(
        username=name,
        email=f"{name}@example.com",
        organization_id=w.org.id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    w.db.add(user)
    await w.db.commit()
    return CurrentUser(user=user, permissions=["*"], accessible_site_ids=sites or set())


async def _submit(
    w: Any, target: dict[str, Any], user: CurrentUser | None = None, **asked: Any
) -> Any:
    payload = BulkOperationCreate(**{"operation": "reboot", "target": target, **asked})
    return await enterprise.create_bulk_operation(payload, db=w.db, user=user or await _user(w))


async def _run_job(w: Any, job_id: UUID, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Runs the job as the worker does; its row as the database holds it."""

    async def _on_device(db: Any, svc: Any, job: Any, device_id: UUID, **_kwargs: Any) -> None:
        w.touched.append(device_id)
        await svc.record_device_result(job, device_id, "success")

    monkeypatch.setattr(bulk, "_execute_on_device", _on_device)
    await bulk._execute_bulk_operation(str(job_id))
    return await _stored_job(w, job_id)


async def _stored_job(w: Any, job_id: UUID) -> Any:
    return (
        await w.db.execute(
            select(
                BulkOperation.status,
                BulkOperation.error_message,
                BulkOperation.device_results,
                BulkOperation.devices_total,
                BulkOperation.devices_completed,
                BulkOperation.devices_skipped,
            ).where(BulkOperation.id == job_id)
        )
    ).one()


async def test_a_sites_reboot_reaches_the_devices_its_controller_reported(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544: "completed, 0 devices"."""
    switch = await _device(w, "sw1")
    adopted = await _device(w, "standalone", controller_id=None, is_adopted=True)
    imported = await _device(w, "phone", controller_id=None, lifecycle_state="managed")

    answer = await _submit(w, {"scope": "site", "scope_id": str(w.site.id)})
    row = await _run_job(w, answer.job_id, monkeypatch)

    assert answer.devices_total == 3
    assert set(w.touched) == {switch.id, adopted.id, imported.id}
    assert (row.status, row.devices_completed) == (BulkOperationStatus.COMPLETED, 3)


_NOT_OURS: list[tuple[str, dict[str, Any], str]] = [
    ("adopting", {"status": "adopting"}, "waits for its adoption"),
    ("omada pending", {"device_metadata": {"statusCategory": 2}}, "waits for its adoption"),
    ("unifi pending", {"device_metadata": {"adopted": False}}, "waits for its adoption"),
    ("retired", {"lifecycle_state": "decommissioned"}, '"decommissioned"'),
    ("maintenance state", {"lifecycle_state": "maintenance"}, '"maintenance"'),
    ("maintenance status", {"status": "maintenance"}, "in maintenance"),
    ("deleted", {"deleted_at": datetime(2026, 12, 1, tzinfo=UTC)}, "does not exist"),
    ("only seen", {"controller_id": None}, "neither on a controller nor adopted"),
]


async def test_a_list_names_the_devices_it_left_out(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544: none of these is one FreeSDN manages (now). Each is in the job's results with
    its reason; the device beside them is rebooted."""
    ours = await _device(w, "sw1")
    others = {(await _device(w, name, **fields)).id: why for name, fields, why in _NOT_OURS}
    named = [str(d) for d in [*others, ours.id]]

    answer = await _submit(w, {"scope": "device_list", "device_ids": named})
    row = await _run_job(w, answer.job_id, monkeypatch)

    assert w.touched == [ours.id]
    assert (row.status, row.devices_total) == (BulkOperationStatus.COMPLETED, len(named))
    assert (row.devices_completed, row.devices_skipped) == (1, len(others))
    said = {UUID(r["device_id"]): r for r in row.device_results}
    for device_id, why in others.items():
        assert said[device_id]["status"] == "skipped"
        assert why in said[device_id]["error"]


async def test_a_sites_job_leaves_them_out_too(w: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """E544: and with nothing left it ends as failed, with the reasons."""
    for name, fields, _why in _NOT_OURS:
        await _device(w, name, **fields)

    answer = await _submit(w, {"scope": "site", "scope_id": str(w.site.id)})
    row = await _run_job(w, answer.job_id, monkeypatch)

    assert w.touched == []
    assert row.status == BulkOperationStatus.FAILED
    assert row.error_message.startswith("No device matched")
    assert "waits for its adoption" in row.error_message


async def test_a_site_without_devices_ends_as_failed(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544: "completed" for a job that had nothing to do."""
    answer = await _submit(w, {"scope": "site", "scope_id": str(w.site.id)})

    row = await _run_job(w, answer.job_id, monkeypatch)

    assert (row.status, row.error_message) == (
        BulkOperationStatus.FAILED,
        "No device matched the target",
    )


async def test_a_list_without_one_managed_device_is_refused(w: Any) -> None:
    """E544: refused at once, with the reason."""
    waiting = await _device(w, "sw", status="adopting")

    with pytest.raises(HTTPException) as refused:
        await _submit(w, {"scope": "device_list", "device_ids": [str(waiting.id)]})

    assert refused.value.status_code == 400
    assert "waits for its adoption" in refused.value.detail
    assert w.sent == []


@pytest.mark.parametrize("scope", ["tag", "device_list"])
async def test_the_permission_is_asked_for_the_sites_that_are_acted_on(w: Any, scope: str) -> None:
    """E544: the devices the check left out were rebooted by nobody; now that the job
    reaches them, the check asks for their site."""
    other = Site(name="Branch", slug=uuid4().hex, organization_id=w.org.id)
    w.db.add(other)
    await w.db.flush()
    mine = await _device(w, "sw1", lifecycle_state="managed")
    theirs = await _device(w, "sw2", site_id=other.id)
    w.db.add_all([DeviceTag(device_id=d.id, tag="edge") for d in (mine, theirs)])
    await w.db.commit()
    target = (
        {"scope": "tag", "tag": "Edge"}
        if scope == "tag"
        else {"scope": "device_list", "device_ids": [str(mine.id), str(theirs.id)]}
    )

    with pytest.raises(HTTPException) as refused:
        await _submit(w, target, await _user(w, {w.site.id}, "site_admin"))

    assert refused.value.status_code == 403
    assert str(other.id) in refused.value.detail
    assert w.sent == []


async def test_a_job_stored_before_the_upgrade_does_not_reach_further_than_then(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544: a site's reboot still waiting in the queue at the upgrade would have done
    nothing to this switch. It must not reboot the site by itself after it."""
    await _device(w, "sw1")
    managed = await _device(w, "sw2", lifecycle_state="managed")
    job = BulkOperation(
        organization_id=w.org.id,
        operation="reboot",
        status=BulkOperationStatus.PENDING,
        target={"scope": "site", "scope_id": str(w.site.id)},
        devices_total=0,
    )
    w.db.add(job)
    await w.db.commit()

    row = await _run_job(w, job.id, monkeypatch)

    assert w.touched == [managed.id]
    assert (row.status, row.devices_total) == (BulkOperationStatus.COMPLETED, 1)


async def test_a_device_that_cannot_be_rebooted_does_not_fail_the_others(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544: a site's job reaches its phones and cameras now. One without a controller
    counted as failed, and the failure limit ended the job before the switches."""
    phone = await _device(w, "phone", controller_id=None, lifecycle_state="managed")
    switch = await _device(w, "sw1")

    class _Switch:
        async def __aenter__(self) -> _Switch:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def reboot_device(self, _device_id: str) -> Any:
            from app.adapters.base import AdapterResult

            w.touched.append(switch.id)
            return AdapterResult.ok({})

    import app.core.runtime_flags as rf

    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(
        "app.services.adapter_factory.build_adapter_for_controller", lambda *_a, **_k: _Switch()
    )
    answer = await _submit(w, {"scope": "site", "scope_id": str(w.site.id)})

    await bulk._execute_bulk_operation(str(answer.job_id))

    status, results = (
        await w.db.execute(
            select(BulkOperation.status, BulkOperation.device_results).where(
                BulkOperation.id == answer.job_id
            )
        )
    ).one()
    said = {UUID(r["device_id"]): r["status"] for r in results}
    assert said == {phone.id: "skipped", switch.id: "success"}, results
    assert w.touched == [switch.id]
    assert status == BulkOperationStatus.COMPLETED


#: What FreeSDN stores as a device's type, and what an older import may have stored.
_BY_HAND = [
    "firewall",
    "gateway",
    "router",
    "server",
    "hypervisor",
    "pbx",
    "voip_phone",
    "nvr",
    "dvr",
    "camera",
    "access_control",
    "intercom",
    "iot",
    "sensor",
    "other",
    "unknown",
    "nas",
    "something new",
]
_REBOOT: dict[str, Any] = {"operation": "reboot"}
_FIRMWARE: dict[str, Any] = {"operation": "firmware_update", "confirm": True}
_STAGED: dict[str, Any] = {
    "rollout": {"strategy": "staged", "stages": [{"percent": 50}, {"percent": 100}]}
}


async def _run_to_the_end(w: Any, job_id: UUID, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The job's runs one after another, each as the message the one before it sent."""
    row = await _run_job(w, job_id, monkeypatch)
    w.sent.pop(0)
    while w.sent:
        message = w.sent.pop(0)
        await bulk._execute_bulk_operation(*message["args"], **message["kwargs"])
        row = await _stored_job(w, job_id)
    return row


@pytest.mark.parametrize("asked", [_REBOOT, _FIRMWARE], ids=["reboot", "firmware"])
@pytest.mark.parametrize("rollout", [{}, _STAGED], ids=["at once", "staged"])
async def test_a_sites_job_takes_its_switches_and_access_points_only(
    w: Any, asked: dict[str, Any], rollout: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544, follow-up: one click took the site's firewall, its storage and its virtual
    machines down with the switches. Each of those is named as skipped instead."""
    taken = [
        (await _device(w, name, device_type=kind)).id
        for name, kind in [("sw1", "switch"), ("ap1", "access_point"), ("ap2", "ap")]
    ]
    left = [(await _device(w, kind, device_type=kind)).id for kind in _BY_HAND]

    answer = await _submit(w, {"scope": "site", "scope_id": str(w.site.id)}, **asked, **rollout)
    row = await _run_to_the_end(w, answer.job_id, monkeypatch)

    assert sorted(w.touched, key=str) == sorted(taken, key=str)
    assert (row.status, row.devices_completed) == (BulkOperationStatus.COMPLETED, len(taken))
    assert (row.devices_total, row.devices_skipped) == (len(taken) + len(left), len(left))
    said = {UUID(r["device_id"]): (r["status"], r.get("error")) for r in row.device_results}
    assert len(row.device_results) == len(said)
    assert {said[d] for d in left} == {
        ("skipped", "left out of a site-wide job: choose it by hand")
    }


@pytest.mark.parametrize("asked", [_REBOOT, _FIRMWARE], ids=["reboot", "firmware"])
async def test_a_firewall_that_is_named_is_taken(
    w: Any, asked: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544, follow-up: chosen by hand, it is what the operator meant."""
    firewall = await _device(w, "fw", device_type="firewall")

    answer = await _submit(w, {"scope": "device_list", "device_ids": [str(firewall.id)]}, **asked)
    row = await _run_job(w, answer.job_id, monkeypatch)

    assert w.touched == [firewall.id]
    assert (row.status, row.devices_skipped) == (BulkOperationStatus.COMPLETED, 0)


@pytest.mark.parametrize(("scope", "word"), [("tag", "tag"), ("device_group", "group")])
async def test_a_tag_or_a_group_does_not_name_a_firewall(
    w: Any, scope: str, word: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544, follow-up: neither shows which devices it holds when the job is started."""
    switch = await _device(w, "sw1")
    firewall = await _device(w, "fw", device_type="firewall")
    group = DeviceGroup(organization_id=w.org.id, site_id=w.site.id, name="edge")
    w.db.add(group)
    await w.db.flush()
    for device in (switch, firewall):
        w.db.add(DeviceTag(device_id=device.id, tag="edge"))
        w.db.add(DeviceGroupMembership(device_id=device.id, group_id=group.id))
    await w.db.commit()
    target = {"tag": "edge"} if scope == "tag" else {"scope_id": str(group.id)}

    answer = await _submit(w, {"scope": scope, **target})
    row = await _run_job(w, answer.job_id, monkeypatch)

    assert w.touched == [switch.id]
    said = {UUID(r["device_id"]): r.get("error") for r in row.device_results}
    assert said[firewall.id] == f"left out of a {word}-wide job: choose it by hand"


async def test_a_site_with_nothing_but_a_firewall_ends_as_failed(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544, follow-up: and says what to do."""
    await _device(w, "fw", device_type="firewall")

    answer = await _submit(w, {"scope": "site", "scope_id": str(w.site.id)})
    row = await _run_job(w, answer.job_id, monkeypatch)

    assert w.touched == []
    assert (row.status, row.devices_skipped) == (BulkOperationStatus.FAILED, 1)
    assert "choose it by hand" in row.error_message


async def test_a_job_made_with_a_firewall_before_the_upgrade_leaves_it_out(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544, follow-up: a site's job that waits in the queue at the upgrade holds the
    firewall among its devices already."""
    firewall = await _device(w, "fw", device_type="firewall")
    switch = await _device(w, "sw1")
    job = BulkOperation(
        organization_id=w.org.id,
        operation="reboot",
        status=BulkOperationStatus.PENDING,
        target={
            "scope": "site",
            "scope_id": str(w.site.id),
            "_run": {"device_ids": [str(firewall.id), str(switch.id)]},
        },
        devices_total=2,
        device_results=[],
    )
    w.db.add(job)
    await w.db.commit()

    row = await _run_job(w, job.id, monkeypatch)

    assert w.touched == [switch.id]
    assert (row.status, row.devices_total) == (BulkOperationStatus.COMPLETED, 2)
    assert [(r["status"], r.get("error")) for r in row.device_results] == [
        ("skipped", "left out of a site-wide job: choose it by hand"),
        ("success", None),
    ]


async def test_a_configuration_still_goes_to_every_managed_device_of_a_site(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544, follow-up: only the two operations that take a device down are held back."""
    firewall = await _device(w, "fw", device_type="firewall")

    answer = await _submit(
        w,
        {"scope": "site", "scope_id": str(w.site.id)},
        operation="push_config",
        config={"ntp": "192.0.2.5"},
    )
    await _run_job(w, answer.job_id, monkeypatch)

    assert w.touched == [firewall.id]


@pytest.mark.parametrize("scope", ["site", "organization"])
async def test_reconcile_all_checks_the_same_devices(
    w: Any, scope: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E544: "Reconcile all" queued nothing for a site its controller filled."""
    from app.schemas.enterprise import ReconcileRequest

    switch = await _device(w, "sw1")
    await _device(w, "waiting", status="adopting")
    queued: list[str] = []
    monkeypatch.setattr(
        reconciliation.reconcile_device,
        "delay",
        lambda device_id: queued.append(device_id),
    )
    monkeypatch.setattr(
        reconciliation.reconcile_device,
        "apply_async",
        lambda args=(), **_kwargs: queued.append(args[0]),
    )

    await enterprise.trigger_reconciliation(
        ReconcileRequest(scope=scope, scope_id=w.site.id if scope == "site" else None),
        db=w.db,
        user=await _user(w),
    )

    assert queued == [str(switch.id)]
    # Taken by the check itself too, which has nothing of this switch to compare yet.
    checked = await reconciliation._reconcile_device(str(switch.id))
    assert checked["reason"].startswith("No device config record"), checked


@pytest.mark.parametrize("field", ["firmware_url", "firmware_version"])
def test_a_firmware_that_cannot_be_chosen_is_refused(field: str) -> None:
    """E552: the job said it had installed the version that was asked for."""
    with pytest.raises(ValidationError, match="cannot be honoured"):
        BulkOperationCreate(
            operation="firmware_update",
            target={"scope": "site", "scope_id": str(uuid4())},
            config={field: "1.2.3"},
            confirm=True,
        )


def test_a_firmware_update_without_a_choice_is_accepted() -> None:
    """E552: the controller's own choice of version."""
    BulkOperationCreate(
        operation="firmware_update",
        target={"scope": "site", "scope_id": str(uuid4())},
        config={},
        confirm=True,
    )


# --------------------------------------------------------------------------
# The real call to the device; only its adapter is a stand-in
# --------------------------------------------------------------------------


class _Adapter:
    """A controller, which knows its devices (``names``) by their MAC only; ``answers`` has
    what it says of one other than "done"."""

    def __init__(self) -> None:
        self.asked: list[str] = []
        self.answers: dict[str, Any] = {}
        self.names: dict[str, str] = {}
        self.silent = False

    async def __aenter__(self) -> _Adapter:
        if self.silent:
            raise AdapterConnectionError("connect timeout")
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    async def reboot_device(self, device_id: str) -> Any:
        name = self.names.get(device_id, f"not known: {device_id}")
        self.asked.append(name)
        answer = self.answers.get(name, AdapterResult.ok({}))
        if isinstance(answer, Exception):
            raise answer
        return answer


@pytest.fixture
def adapter(monkeypatch: pytest.MonkeyPatch) -> _Adapter:
    import app.core.runtime_flags as rf

    controller = _Adapter()
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(
        "app.services.adapter_factory.build_adapter_for_controller", lambda *_a, **_k: controller
    )
    return controller


async def _reboot_job(w: Any, target: dict[str, Any], **asked: Any) -> Any:
    """The job through all its runs, and what it says of each device."""
    answer = await _submit(w, target, **asked)
    w.sent.clear()
    await bulk._execute_bulk_operation(str(answer.job_id))
    while w.sent:
        message = w.sent.pop(0)
        await bulk._execute_bulk_operation(*message["args"], **message["kwargs"])
    row = await _stored_job(w, answer.job_id)
    return row, {UUID(r["device_id"]): (r["status"], r.get("error")) for r in row.device_results}


async def _switches(w: Any, adapter: _Adapter, count: int, **first: Any) -> list[Device]:
    """Switches named a, b, c...; ``first`` is what only the first one has. Each has an id
    stamped by FreeSDN beside its MAC."""
    rows = []
    for n in range(count):
        tail = uuid4().hex[:8].upper()
        mac = ":".join(["02", "5D", *(tail[i : i + 2] for i in range(0, 8, 2))])
        adapter.names[mac] = f"sw-{chr(97 + n)}"
        rows.append(
            await _device(
                w,
                adapter.names[mac],
                mac_address=mac,
                external_id=f"switch:{uuid4()}",
                created_at=datetime(2026, 11, 28 - n, tzinfo=UTC),
                **(first if n == 0 else {}),
            )
        )
    return rows


async def test_a_device_is_named_to_its_controller_by_its_mac(w: Any, adapter: _Adapter) -> None:
    """E626: a device with an id stamped by FreeSDN ("switch:<row id>") was asked for by
    that, which its controller does not list, so its reboot was "not found"."""
    [switch] = await _switches(w, adapter, 1)

    _row, said = await _reboot_job(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert adapter.asked == ["sw-a"]
    assert said[switch.id][0] == "success"


async def test_a_job_reboots_the_box_behind_a_firewalls_controller_once(
    w: Any, adapter: _Adapter
) -> None:
    """Review, point 1: the adapter of a firewall ignores the device id, so each row under
    its controller rebooted the box, one after another in the same job."""
    fw = Controller(
        name="fw", controller_type="opnsense", host="192.0.2.7", port=443, site_id=w.site.id
    )
    w.db.add(fw)
    await w.db.commit()
    rows = [
        await _device(
            w,
            name,
            device_type="firewall",
            controller_id=fw.id,
            ip_address=address,
            created_at=datetime(2026, 11, day, tzinfo=UTC),
        )
        for name, address, day in [
            ("copy", "192.0.2.7", 1),
            ("old address", "192.0.2.99", 3),
            ("the box", "192.0.2.7", 2),
        ]
    ]

    row, said = await _reboot_job(
        w, {"scope": "device_list", "device_ids": [str(r.id) for r in rows]}
    )

    assert len(adapter.asked) == 1
    assert (row.status, row.devices_completed) == (BulkOperationStatus.COMPLETED, 1)
    assert [said[r.id][0] for r in rows] == ["skipped", "skipped", "success"]
    assert '"the box"' in said[rows[0].id][1]


_GONE = [
    pytest.param({"status": "offline"}, None, id="stored as offline"),
    pytest.param({}, AdapterResult.fail("no such device", error_code="NOT_FOUND"), id="unknown"),
    pytest.param({}, DeviceOfflineError("sw-a is offline"), id="says it is offline"),
]


@pytest.mark.parametrize(("stored", "answer"), _GONE)
async def test_one_device_that_is_gone_does_not_end_the_job(
    w: Any, adapter: _Adapter, stored: dict[str, Any], answer: Any
) -> None:
    """Review, point 2: first in the list, it was one failure in one device, 100 %, and
    the job stopped before every other device."""
    switches = await _switches(w, adapter, 4, **stored)
    if answer is not None:
        adapter.answers["sw-a"] = answer

    row, said = await _reboot_job(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert (row.status, row.devices_completed) == (BulkOperationStatus.COMPLETED, 3), said
    assert said[switches[0].id][0] == "skipped"
    assert "not reachable" in said[switches[0].id][1]


async def test_a_controller_that_does_not_answer_is_not_a_failure_of_its_devices(
    w: Any, adapter: _Adapter
) -> None:
    """Review, point 2: nothing was sent, so nothing failed; no device was rebooted, and
    each result says why."""
    switches = await _switches(w, adapter, 2)
    adapter.silent = True

    row, said = await _reboot_job(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert {said[s.id][0] for s in switches} == {"skipped"}
    assert row.devices_completed == 0
    assert adapter.asked == []


async def test_an_answer_that_was_lost_is_a_failure(w: Any, adapter: _Adapter) -> None:
    """Review, point 2: the device was asked and may have done it; that is not "not
    reachable"."""
    [switch] = await _switches(w, adapter, 1)
    adapter.answers["sw-a"] = AdapterTimeoutError("read timeout")

    _row, said = await _reboot_job(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert said[switch.id][0] == "failed"


@pytest.mark.parametrize("code", [OUTCOME_UNKNOWN, None])
async def test_only_a_refusal_is_called_one(w: Any, adapter: _Adapter, code: str | None) -> None:
    """E1259: a router that restarts at once sends no answer to the reboot. The job said
    "refused by device" of it, with "it may be restarting" behind."""
    [switch] = await _switches(w, adapter, 1)
    adapter.answers["sw-a"] = AdapterResult.fail("it may be restarting", error_code=code)

    _row, said = await _reboot_job(w, {"scope": "site", "scope_id": str(w.site.id)})

    status, error = said[switch.id]
    assert status == "failed" and "it may be restarting" in error
    assert ("refused" in error, "may have been made" in error) == (code is None, code is not None)


async def test_the_failures_are_judged_against_the_whole_job(w: Any, adapter: _Adapter) -> None:
    """Review, point 2: one refusal in twenty is the 5 % the job allows, wherever in the
    order it comes."""
    await _switches(w, adapter, 20)
    adapter.answers["sw-a"] = AdapterResult.fail("busy", error_code="BUSY")

    row, _said = await _reboot_job(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert len(adapter.asked) == 20
    assert row.devices_completed == 19


async def test_the_failures_are_judged_against_their_stage(w: Any, adapter: _Adapter) -> None:
    """Review, point 2: half of the first stage refused, so the second does not begin,
    small as that is against the whole job."""
    await _switches(w, adapter, 20)
    adapter.answers["sw-a"] = AdapterResult.fail("busy", error_code="BUSY")

    row, _said = await _reboot_job(
        w,
        {"scope": "site", "scope_id": str(w.site.id)},
        rollout={"strategy": "staged", "stages": [{"percent": 10}, {"percent": 100}]},
    )

    assert adapter.asked == ["sw-a"]
    assert row.status == BulkOperationStatus.FAILED


async def test_a_site_is_taken_in_one_order(w: Any, adapter: _Adapter) -> None:
    """Review, point 2: the database's own order put a device that was written last at the
    end, so a stage held other devices at every run."""
    switches = await _switches(w, adapter, 5)
    for switch in reversed(switches):
        switch.notes = "written again"
        await w.db.commit()

    await _reboot_job(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert adapter.asked == [f"sw-{letter}" for letter in "abcde"]


async def test_a_list_is_taken_in_the_order_it_names(w: Any, adapter: _Adapter) -> None:
    """Review, point 2."""
    switches = await _switches(w, adapter, 4)
    named = [switches[n] for n in (2, 0, 3, 1)]

    await _reboot_job(w, {"scope": "device_list", "device_ids": [str(s.id) for s in named]})

    assert adapter.asked == ["sw-c", "sw-a", "sw-d", "sw-b"]
