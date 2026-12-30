# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A reboot goes to the box only through the row that stands for it.

The adapters of a firewall, a router, a camera and a recorder reach one box and ignore the
device id they are given, so a reboot of any other row under such a controller rebooted
that box: a copy from the time discovery could not match a box without a MAC, the row of
an address it no longer has, a camera adopted under its recorder's controller.

The routes and the database are real; the adapter is a stand-in that notes what it is sent.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.api.v1.endpoints import devices as routes
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User, UserSiteAccess
from app.models.devices import Device

_BOX = "192.0.2.7"


class _Adapter:
    """Reboots the one box it reaches, whatever it is asked for."""

    def __init__(self) -> None:
        self.reboots: list[str | None] = []
        self.upgrades: list[str | None] = []

    async def __aenter__(self) -> _Adapter:
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    def has_capability(self, *_args: Any, **_kwargs: Any) -> bool:
        return True

    async def reboot_device(self, device_id: str | None) -> Any:
        self.reboots.append(device_id)
        return AdapterResult.ok({}, message="Reboot initiated")

    async def upgrade_firmware(self, device_id: str | None) -> Any:
        self.upgrades.append(device_id)
        return AdapterResult.ok({}, message="Upgrade started")


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = Organization(name="Box", slug="box-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="HQ", slug=uuid4().hex, organization_id=org.id)
    user = User(
        username=uuid4().hex[:12],
        email=f"{uuid4().hex[:12]}@example.com",
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.commit()
    adapter = _Adapter()

    async def _adapter(_device: Any) -> _Adapter:
        return adapter

    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(routes, "_get_adapter_for_device", _adapter)
    monkeypatch.setattr(
        "app.services.adapter_factory.build_adapter_for_controller", lambda *_a, **_k: adapter
    )
    monkeypatch.setattr(
        "app.services.device_control.build_adapter_for_controller", lambda *_a, **_k: adapter
    )
    return SimpleNamespace(
        db=db_session,
        org=org,
        site=site,
        adapter=adapter,
        user=CurrentUser(user=user, permissions=["*"]),
        ctrl=None,
    )


async def _controller(w: Any, kind: str, host: str = _BOX) -> Controller:
    ctrl = Controller(name=kind, controller_type=kind, host=host, port=443, site_id=w.site.id)
    w.db.add(ctrl)
    await w.db.commit()
    w.ctrl = ctrl
    return ctrl


async def _row(w: Any, name: str, *, day: int = 1, **fields: Any) -> Device:
    row = Device(
        **{
            "name": name,
            "device_type": "firewall",
            "site_id": w.site.id,
            "controller_id": w.ctrl.id,
            "status": "online",
            "ip_address": _BOX,
            "created_at": datetime(2026, 11, day, tzinfo=UTC),
            **fields,
        }
    )
    w.db.add(row)
    await w.db.commit()
    return row


async def _reboot(w: Any, device_id: UUID) -> Any:
    return await routes.reboot_device(device_id, w.user, w.db, confirm=True)


@pytest.mark.parametrize("kind", ["opnsense", "pfsense", "mikrotik", "openwrt", "hikvision"])
async def test_only_the_boxs_own_row_reboots_it(w: Any, kind: str) -> None:
    """The refusal names the row to choose."""
    await _controller(w, kind, host=f"https://{_BOX}:8443")
    moved = await _row(w, "old address", day=3, ip_address="192.0.2.99")
    copy = await _row(w, "copy", day=1)
    box = await _row(w, "the box", day=2)

    for other in (moved, copy):
        with pytest.raises(HTTPException) as refused:
            await _reboot(w, other.id)
        assert refused.value.status_code == 409
        assert "Nothing was sent" in refused.value.detail
        assert '"the box"' in refused.value.detail
    assert w.adapter.reboots == []

    assert (await _reboot(w, box.id))["success"] is True
    assert len(w.adapter.reboots) == 1


async def test_a_box_behind_a_name_is_the_row_discovery_named(w: Any) -> None:
    """A controller added by its host name has no address to compare: the row discovery
    named after the box's own answer stands for it."""
    await _controller(w, "opnsense", host="fw.example.test")
    by_api = await _row(w, "added by API", day=4)
    found = await _row(w, "fw", day=2, discovery_data={"source_name": "fw"})

    with pytest.raises(HTTPException) as refused:
        await _reboot(w, by_api.id)
    assert refused.value.status_code == 409

    await _reboot(w, found.id)
    assert len(w.adapter.reboots) == 1


@pytest.mark.parametrize(
    ("host", "listed", "gone"),
    [
        ("fw.example.test", "192.0.2.7", "192.0.2.7"),
        ("fw.example.test", "192.168.1.1", "192.168.1.1"),
        (_BOX, _BOX, _BOX),
        (_BOX, "192.168.1.1", _BOX),
    ],
    ids=["by name", "by name, a router's inner address", "by address", "reports another one"],
)
@pytest.mark.parametrize("newer", ["the one that is gone", "the one that stands there"])
async def test_the_box_is_the_row_its_controller_still_lists(
    w: Any, newer: str, host: str, listed: str, gone: str
) -> None:
    """E1578: a box was replaced, and later put back or not. Both rows are named by the
    discovery, and the newer one was rebooted and written down, whichever box stood there."""
    ctrl = await _controller(w, "openwrt", host=host)
    day = {True: 5, False: 2}
    box = await _row(
        w,
        "stands there",
        day=day[newer == "the one that stands there"],
        ip_address=listed,
        mac_address="02:00:5E:00:53:01",
        discovery_data={"source_name": "router"},
    )
    replaced = await _row(
        w,
        "gone",
        day=3,
        ip_address=gone,
        mac_address="02:00:5E:00:53:02",
        discovery_data={"source_name": "router", "unlisted_by": str(ctrl.id)},
    )

    with pytest.raises(HTTPException) as refused:
        await _reboot(w, replaced.id)
    assert refused.value.status_code == 409
    assert '"stands there"' in refused.value.detail and host in refused.value.detail
    assert w.adapter.reboots == []

    assert (await _reboot(w, box.id))["success"] is True
    assert len(w.adapter.reboots) == 1


async def test_a_box_its_controller_did_not_list_last_time_can_be_rebooted(w: Any) -> None:
    """E1578, the other side: it is the only row, so there is no other box to take."""
    ctrl = await _controller(w, "openwrt")
    said = {"source_name": "router", "unlisted_by": str(ctrl.id)}
    box = await _row(w, "router", discovery_data=said)

    assert (await _reboot(w, box.id))["success"] is True


async def test_a_row_nobody_can_tell_is_the_box_is_not_rebooted(w: Any) -> None:
    """A camera adopted by API under its recorder's controller, alone there: its reboot
    was the recorder's."""
    await _controller(w, "hikvision")
    camera = await _row(w, "camera", device_type="camera", ip_address="192.0.2.50")

    with pytest.raises(HTTPException) as refused:
        await _reboot(w, camera.id)

    assert refused.value.status_code == 409
    assert "sync the controller" in refused.value.detail
    assert w.adapter.reboots == []


async def test_a_box_with_a_gateways_row_is_rebooted_by_its_controllers_row(w: Any) -> None:
    """Review of the third round, point 5: the refusal named the gateway's row, which has
    no controller, so this route refused that one as well. A second row of the controller
    is refused as ever, with the one to choose."""
    ctrl = await _controller(w, "opnsense")
    copy = await _row(w, "copy", day=1)
    found = await _row(w, "found by the controller", day=2)
    gateway = await _row(w, "gateway", controller_id=None, external_id=f"gateway:{ctrl.id}")

    for other, status in ((gateway, 400), (copy, 409)):
        with pytest.raises(HTTPException) as refused:
            await _reboot(w, other.id)
        assert refused.value.status_code == status
    assert '"found by the controller"' in refused.value.detail

    assert (await _reboot(w, found.id))["success"] is True
    assert len(w.adapter.reboots) == 1


async def test_a_bulk_job_reboots_the_box_through_its_gateways_row(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review of the third round, point 5: a bulk job reaches the gateway's row, so a job
    with both reboots the box once."""
    from app.services.box_row import NotTheBoxError
    from app.tasks import bulk_operations as bulk

    ctrl = await _controller(w, "opnsense")
    found = await _row(w, "found by the controller")
    await _row(w, "gateway", controller_id=None, external_id=f"gateway:{ctrl.id}")

    async def _adapter(_db: Any, _device: Any) -> Any:
        return w.adapter, ""

    monkeypatch.setattr(bulk, "_bulk_adapter", _adapter)
    with pytest.raises(NotTheBoxError) as refused:
        await bulk._reboot_device(w.db, found, actor_id=w.user.id)

    assert '"gateway"' in refused.value.detail
    assert w.adapter.reboots == []


async def test_a_controller_that_tells_its_devices_apart_is_not_asked_for_a_box(w: Any) -> None:
    """Omada, UniFi: every row is a device of its own, at another address."""
    await _controller(w, "omada")
    rows = [
        await _row(w, f"sw{n}", device_type="switch", ip_address=f"192.0.2.{20 + n}")
        for n in range(2)
    ]

    for row in rows:
        await _reboot(w, row.id)

    assert len(w.adapter.reboots) == 2


async def test_a_batch_reboots_the_box_once(w: Any) -> None:
    """The device list's batch: the copy is answered as rejected, with the reason."""
    await _controller(w, "pfsense")
    copy = await _row(w, "copy", day=1)
    box = await _row(w, "the box", day=2)

    out = await routes.batch_reboot_devices(
        routes.BatchActionIn(device_ids=[copy.id, box.id]), w.user, w.db, confirm=True
    )

    said = {str(r["device_id"]): r for r in out["results"]}
    assert said[str(box.id)]["success"] is True, said
    assert said[str(copy.id)]["success"] is False
    assert '"the box"' in str(said[str(copy.id)])
    assert len(w.adapter.reboots) == 1


async def test_the_network_modules_reboot_asks_the_same(w: Any) -> None:
    """The module's own route and every automation go through the device control service."""
    from app.modules.network.api import _action_error_status
    from app.services.device_control import DeviceControlService

    await _controller(w, "mikrotik")
    copy = await _row(w, "copy", day=1)
    await _row(w, "the box", day=2)

    answer = await DeviceControlService(w.db).reboot_device(copy.id)

    assert (answer.success, answer.error) == (False, "not_the_box")
    assert '"the box"' in answer.message
    assert _action_error_status(answer.error) == 409
    assert w.adapter.reboots == []


async def _site_limited(w: Any, site: Site) -> CurrentUser:
    """A user who may only see ``site``."""
    name = uuid4().hex[:12]
    user = User(
        username=name,
        email=f"{name}@example.com",
        organization_id=w.org.id,
        role="site_admin",
        hashed_password="x",
        is_active=True,
    )
    w.db.add(user)
    await w.db.flush()
    w.db.add(UserSiteAccess(user_id=user.id, site_id=site.id, access_level="admin"))
    await w.db.commit()
    return CurrentUser(
        user=user,
        permissions=["*"],
        accessible_site_ids={site.id},
        site_access_levels={site.id: "admin"},
    )


@pytest.mark.parametrize("known", [True, False], ids=["the box is known", "it is not"])
async def test_the_refusal_keeps_another_sites_box_to_itself(w: Any, known: bool) -> None:
    """Review of the third round, point 7: a row in the caller's site under a controller of
    another site. The refusal named that site's box and its address."""
    branch = Site(name="Branch", slug=uuid4().hex, organization_id=w.org.id)
    w.db.add(branch)
    await w.db.commit()
    await _controller(w, "opnsense")
    here = await _row(w, "here", site_id=branch.id, ip_address="192.0.2.99")
    if known:
        await _row(w, "secret-fw")
    caller = await _site_limited(w, branch)

    with pytest.raises(HTTPException) as refused:
        await routes.reboot_device(here.id, caller, w.db, confirm=True)

    assert refused.value.status_code == 409
    assert "Nothing was sent" in refused.value.detail
    assert "secret-fw" not in refused.value.detail and _BOX not in refused.value.detail

    with pytest.raises(HTTPException) as refused:
        await _reboot(w, here.id)  # who sees the whole organization is told
    assert _BOX in refused.value.detail
    assert w.adapter.reboots == []


async def test_a_batch_upgrades_the_box_once(w: Any) -> None:
    """Review of the third round: two rows of one box in a batch upgrade were two upgrades."""
    await _controller(w, "pfsense")
    copy = await _row(w, "copy", day=1)
    box = await _row(w, "the box", day=2)

    out = await routes.batch_upgrade_firmware(
        routes.BatchActionIn(device_ids=[copy.id, box.id]), w.user, w.db, confirm=True
    )

    said = {str(r["device_id"]): r for r in out["results"]}
    assert said[str(box.id)]["success"] is True, said
    assert '"the box"' in str(said[str(copy.id)])
    assert len(w.adapter.upgrades) == 1


async def test_a_bulk_job_upgrades_the_box_once(w: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review of the third round: the same for a bulk job."""
    from app.services.box_row import NotTheBoxError
    from app.tasks import bulk_operations as bulk

    await _controller(w, "pfsense")
    copy = await _row(w, "copy", day=1)
    box = await _row(w, "the box", day=2)
    monkeypatch.setattr(bulk, "_adapter_for_device", lambda _device: w.adapter)

    with pytest.raises(NotTheBoxError):
        await bulk._firmware_update_device(w.db, copy, None, actor_id=w.user.id)
    await bulk._firmware_update_device(w.db, box, None, actor_id=w.user.id)

    assert len(w.adapter.upgrades) == 1
