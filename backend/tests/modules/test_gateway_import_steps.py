# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The import wizard's steps, and the reads both imports make. Real PostgreSQL and Valkey.

* E1490: the wizard, "Import from brain" and the alignment check asked a gateway with their
  database transaction open, while a poll was talking to it, and also one whose sync is
  switched off.
* E1493: only the step was looked at. A cancelled import could be applied, and a cancel
  after the last step called an import cancelled whose VLANs were distributed.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.core.config import settings
from app.core.device_slot import device_slots, gateway_slot_key
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import import_api, reconciliation_api
from app.modules.gateway.models import CanonicalVLAN, ImportSession
from app.modules.gateway.services.distribution_service import (
    DistributionLockError,
    DistributionService,
)
from app.modules.gateway.services.import_service import ImportService
from app.modules.gateway.services.reconciliation_service import ReconciliationService
from app.modules.gateway.services.role_map_service import RoleMapService
from tests.modules.test_gateway_import_wizard import (
    CHR_VLANS,
    OPENWRT_VLANS,
    _admin,
    _site,
    _step,
)
from tests.modules.test_gateway_import_wizard import boxes as boxes  # noqa: F401
from tests.modules.test_gateway_import_wizard import writable as writable  # noqa: F401
from tests.modules.test_gateway_reconcile_unread_values import _Device, _vlan, _world

TWO_VLANS = [CHR_VLANS[0], {**CHR_VLANS[0], "id": "*2", "name": "vlan31", "vlan_id": 31}]
PAUSED = "Sync is switched off for this gateway"
BUSY = "FreeSDN is already talking to this gateway: try again in a minute"


class _Watched(_Device):
    """Notes at each read whether a transaction was open and who had the device."""

    def __init__(self, db: Any, *args: Any) -> None:
        super().__init__(*args)
        self.db = db
        self.key = ""
        self.seen: list[tuple[bool, bool]] = []
        self.then: Any = None

    async def get_vlan_devices(self) -> Any:
        self.seen.append((self.db.in_transaction(), bool(device_slots.holders(self.key))))
        if self.then is not None:
            await self.then()
        return await super().get_vlan_devices()


async def _started(db: Any, boxes: dict[str, Any], brain: _Watched, *limbs: _Watched) -> Any:
    """An import on its second step, its rows committed as a request does."""
    org, site, gws = await _site(db, "mikrotik", *("openwrt" for _ in limbs))
    for gw, box in zip(gws, (brain, *limbs), strict=True):
        boxes[str(gw.id)] = box
        box.key = gateway_slot_key(gw)
    svc = ImportService(db)
    session = await svc.start_session(org.id, site.id)
    await db.commit()
    roles = {str(gw.id): "limb" if i else "brain" for i, gw in enumerate(gws)}
    return SimpleNamespace(
        org_id=org.id,
        site_id=site.id,
        gws=gws,
        svc=svc,
        session=session,
        user=_admin(org.id),
        roles=roles,
    )


async def _send(w: Any, payload: dict[str, Any]) -> Any:
    return await _step(w.svc, w.session, w.user, payload)


async def _refused(call: Any) -> str:
    with pytest.raises(HTTPException) as refusal:
        await call
    assert refusal.value.status_code == 400
    return str(refusal.value.detail)


async def _stored(db: Any, w: Any) -> ImportSession:
    await db.refresh(w.session)
    return w.session


async def _tags(db: Any, w: Any) -> list[int]:
    found = await db.scalars(
        select(CanonicalVLAN.vlan_id).where(CanonicalVLAN.site_id == w.site_id)
    )
    return sorted(found.all())


@pytest.fixture
def distributed(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The distribution, without its devices; ``then`` is run for each VLAN."""
    state = SimpleNamespace(tags=[], then=None)

    async def distribute(self: Any, vlan: Any, _role_map: Any, *, triggered_by: Any = None) -> Any:
        assert _role_map.assignments  # still loaded
        state.tags.append(vlan.vlan_id)
        if state.then is not None:
            await state.then(self.db)
        return SimpleNamespace(id=uuid4(), status="completed", error_message=None)

    monkeypatch.setattr(DistributionService, "distribute_vlan", distribute)
    return state


async def _gateway(db: Any, gateway_id: Any) -> Any:
    return await db.get(GatewayConnection, gateway_id)


def _hold(monkeypatch: pytest.MonkeyPatch, gw: Any) -> Any:
    """Another poller has the gateway, and nobody waits for it here."""
    monkeypatch.setattr(settings, "DEVICE_UI_READ_MAX_WAIT_SECONDS", 0.0)
    lease = device_slots.try_acquire(gateway_slot_key(gw), "gateway full sync", ttl=60)
    assert lease is not None and lease.guarded, "the test needs real Valkey"
    return lease


# E1490: the device's turn, and no transaction while it is asked


async def test_the_wizard_holds_the_device_and_no_transaction(
    db_session, boxes, distributed, writable
) -> None:
    brain, limb = _Watched(db_session, CHR_VLANS), _Watched(db_session, OPENWRT_VLANS)
    w = await _started(db_session, boxes, brain, limb)

    scanned = await _send(w, {"roles": w.roles})
    assert (scanned.current_step, scanned.conflicts) == (4, [])
    assert (brain.seen, limb.seen) == ([(False, True)], [(False, True)])

    done = await _send(w, {"decisions": {"vlan:30": "import"}})
    assert (done.status, done.verification_report["status"]) == ("completed", "verified")
    assert brain.seen == [(False, True)] * 2  # read back
    assert not device_slots.holders(brain.key)


@pytest.mark.parametrize("why", [PAUSED, BUSY])
async def test_the_wizard_leaves_a_gateway_alone_and_says_why(
    db_session, boxes, distributed, writable, monkeypatch, why: str
) -> None:
    brain = _Watched(db_session, CHR_VLANS)
    w = await _started(db_session, boxes, brain)
    lease = None
    if why == BUSY:
        lease = _hold(monkeypatch, w.gws[0])
    else:
        w.gws[0].sync_enabled = False
        await db_session.commit()

    scanned = await _send(w, {"roles": w.roles})
    device_slots.release(lease)

    assert brain.connected_reads == []
    [conflict] = scanned.conflicts
    assert (conflict["type"], conflict["message"]) == ("scan_error", f"lab-mikrotik: {why}")


async def test_a_brain_that_is_busy_afterwards_is_not_called_verified(
    db_session, boxes, distributed, writable, monkeypatch
) -> None:
    brain = _Watched(db_session, CHR_VLANS)
    w = await _started(db_session, boxes, brain)
    await _send(w, {"roles": w.roles})
    lease = _hold(monkeypatch, w.gws[0])

    done = await _send(w, {"decisions": {"vlan:30": "import"}})
    device_slots.release(lease)

    assert len(brain.seen) == 1
    [mismatch] = done.verification_report["mismatches"]
    assert mismatch["issue"] == f"The brain's VLANs could not be read back: {BUSY}"


async def test_import_from_brain_and_alignment_hold_the_device_and_no_transaction(
    db_session, monkeypatch
) -> None:
    brain, limb = _Watched(db_session, CHR_VLANS), _Watched(db_session, OPENWRT_VLANS)
    org, site, role_map = await _world(
        db_session, monkeypatch, ("mikrotik", brain), ("openwrt", limb)
    )
    db_session.add(_vlan(org, site, 30))
    await db_session.commit()
    for assignment, box in zip(role_map.assignments, (brain, limb), strict=True):
        box.key = gateway_slot_key(await _gateway(db_session, assignment.gateway_id))
    await db_session.commit()
    service = ReconciliationService(db_session)

    imported = await service.import_from_brain(role_map, org_id=org.id, dry_run=True)
    await db_session.commit()
    report = await service.check_alignment(role_map, org_id=org.id)

    assert (imported.errors, report.errors, report.aligned) == ([], [], 2)
    assert (brain.seen, limb.seen) == ([(False, True)] * 2, [(False, True)])


@pytest.mark.parametrize("why", [PAUSED, BUSY])
async def test_import_from_brain_and_alignment_say_why_a_gateway_was_not_asked(
    db_session, monkeypatch, why: str
) -> None:
    brain = _Watched(db_session, CHR_VLANS)
    org, site, role_map = await _world(db_session, monkeypatch, ("mikrotik", brain))
    db_session.add(_vlan(org, site, 30))
    gw = await _gateway(db_session, role_map.assignments[0].gateway_id)
    lease = None
    if why == BUSY:
        lease = _hold(monkeypatch, gw)
    else:
        gw.sync_enabled = False
    await db_session.commit()
    service = ReconciliationService(db_session)

    imported = await service.import_from_brain(role_map, org_id=org.id)
    report = await service.check_alignment(role_map, org_id=org.id)
    device_slots.release(lease)

    assert brain.connected_reads == []
    assert (imported.created, imported.unchanged) == (0, 0)
    [error] = imported.errors
    assert error.endswith(why)
    [item] = report.items
    assert (item.status, item.details["message"], report.score) == ("error", why, 0.0)


async def test_the_answer_names_the_vlans_the_brain_does_not_have(
    db_session, monkeypatch
) -> None:
    """E1492: the import found them and its answer left them out."""
    brain = _Watched(db_session, CHR_VLANS)
    org, site, _role_map = await _world(db_session, monkeypatch, ("mikrotik", brain))
    gone = _vlan(org, site, 77)
    db_session.add_all([_vlan(org, site, 30), gone])
    await db_session.commit()

    answer = await reconciliation_api.import_from_brain(
        site.id,
        reconciliation_api.ImportRequest(dry_run=True),
        _admin(org.id),
        ReconciliationService(db_session),
        RoleMapService(db_session),
    )

    assert [(o.vlan_id, o.canonical_vlan_uuid, o.name) for o in answer.orphaned] == [
        (77, str(gone.id), gone.name)
    ]


# E1493: a cancelled import, and one that is over


async def test_a_cancelled_import_takes_no_step(db_session, boxes, distributed, writable) -> None:
    brain = _Watched(db_session, CHR_VLANS)
    w = await _started(db_session, boxes, brain)
    await import_api.cancel_import(w.session.id, current_user=w.user, svc=w.svc)
    assert "This import is cancelled" in await _refused(_send(w, {"roles": w.roles}))
    assert brain.seen == []

    w.session = await w.svc.start_session(w.org_id, w.site_id)
    await _send(w, {"roles": w.roles})
    await import_api.cancel_import(w.session.id, current_user=w.user, svc=w.svc)
    said = await _refused(_send(w, {"decisions": {"vlan:30": "import"}}))
    assert "This import is cancelled" in said
    assert (distributed.tags, await _tags(db_session, w)) == ([], [])
    # A second cancel asks for what is so already.
    await import_api.cancel_import(w.session.id, current_user=w.user, svc=w.svc)
    assert (await _stored(db_session, w)).status == "cancelled"


async def test_a_completed_import_cannot_be_cancelled(
    db_session, boxes, distributed, writable
) -> None:
    w = await _started(db_session, boxes, _Watched(db_session, CHR_VLANS))
    await _send(w, {"roles": w.roles})
    await _send(w, {"decisions": {"vlan:30": "import"}})

    cancel = import_api.cancel_import(w.session.id, current_user=w.user, svc=w.svc)
    assert "This import is completed" in await _refused(cancel)
    assert (await _stored(db_session, w)).status == "completed"


async def test_an_import_cancelled_during_its_scan_stays_cancelled(
    db_session, boxes, distributed, writable
) -> None:
    brain = _Watched(db_session, CHR_VLANS)
    w = await _started(db_session, boxes, brain)

    async def cancel() -> None:
        await w.svc.cancel_session(w.session.id, org_id=w.org_id)
        await db_session.commit()

    brain.then = cancel
    assert "This import is cancelled" in await _refused(_send(w, {"roles": w.roles}))
    session = await _stored(db_session, w)
    assert (session.status, session.current_step, session.scan_results) == ("cancelled", 2, {})


async def test_a_cancel_stops_the_vlans_that_are_not_sent_yet(
    db_session, boxes, distributed, writable
) -> None:
    w = await _started(db_session, boxes, _Watched(db_session, TWO_VLANS))
    await _send(w, {"roles": w.roles})

    async def cancel(_db: Any) -> None:
        await w.svc.cancel_session(w.session.id, org_id=w.org_id)

    distributed.then = cancel
    done = await _send(w, {"decisions": {"vlan:30": "import", "vlan:31": "import"}})

    assert (distributed.tags, await _tags(db_session, w)) == ([30], [30])
    assert done.status == "cancelled"
    [left] = done.verification_report["mismatches"]
    assert (left["vlan_tag"], left["type"]) == (31, "not_applied")


async def test_a_site_that_is_busy_costs_only_its_own_vlan(
    db_session, boxes, distributed, writable
) -> None:
    """The refusal of a site another distribution holds rolls back: every VLAN the import
    had made went with it, and the next one failed the request."""
    w = await _started(db_session, boxes, _Watched(db_session, TWO_VLANS))
    await _send(w, {"roles": w.roles})
    await db_session.commit()

    async def busy(db: Any) -> None:
        distributed.then = None
        await db.rollback()
        raise DistributionLockError("Site is locked by another distribution")

    distributed.then = busy
    done = await _send(w, {"decisions": {"vlan:30": "import", "vlan:31": "import"}})

    assert (distributed.tags, await _tags(db_session, w)) == ([30, 31], [30, 31])
    assert (done.status, len(done.distribution_ids)) == ("completed", 1)
    [issue] = done.verification_report["mismatches"]
    assert (issue["vlan_tag"], issue["type"]) == (30, "not_distributed")


async def test_an_import_that_failed_can_be_sent_again(
    db_session, boxes, distributed, writable
) -> None:
    w = await _started(db_session, boxes, _Watched(db_session, TWO_VLANS))
    await _send(w, {"roles": w.roles})
    await db_session.commit()

    async def fails(_db: Any) -> None:
        # Seen by a second click, and by a page that is loaded meanwhile.
        assert (await _stored(db_session, w)).current_step == 5
        raise RuntimeError("unexpected")

    distributed.then = fails
    choice = {"decisions": {"vlan:30": "import", "vlan:31": "import"}}
    with pytest.raises(RuntimeError, match="unexpected"):
        await _send(w, choice)
    await db_session.rollback()  # as the request's session does
    session = await _stored(db_session, w)
    assert (session.status, session.current_step) == ("in_progress", 4)
    assert await _tags(db_session, w) == [30]

    distributed.then = None
    done = await _send(w, choice)
    assert (done.status, await _tags(db_session, w)) == ("completed", [30, 31])
    [issue] = done.verification_report["mismatches"]
    assert (issue["vlan_tag"], issue["type"]) == (30, "already_managed")
