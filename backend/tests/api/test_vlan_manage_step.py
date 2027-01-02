# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The step "manage this VLAN" (D4, decided 2026-12-11).

A VLAN record FreeSDN has no proof of creating on its controller changes only in
FreeSDN (``vlan_records``). The step lists the controller's VLANs with the record's
tag, and once someone confirms one, the record's edits go to that VLAN again.
Another record that already changes it keeps it. Real PostgreSQL; the controller is
a stand-in that lists VLANs and records the edits sent to it.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import text

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import network as ep
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.modules.network.models import Network
from app.services import controller_sync, vlan_records


class _Listing:
    """A controller that lists VLANs and takes VLAN edits by id."""

    def __init__(self, listed: Any) -> None:
        self.listed = listed
        self.updates: list[tuple[str, dict[str, Any]]] = []

    async def __aenter__(self) -> _Listing:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get_vlans(self, site_id: str | None = None) -> Any:
        if isinstance(self.listed, Exception):
            raise self.listed
        return self.listed

    async def update_vlan(self, vlan_id: str, changes: dict[str, Any]) -> AdapterResult:
        self.updates.append((vlan_id, changes))
        return AdapterResult.ok({"id": vlan_id})

    async def delete_vlan(self, vlan_id: str) -> AdapterResult:
        return AdapterResult.ok({"id": vlan_id})


class _ListingOnly:
    """A controller that lists VLANs but takes no VLAN edits (UniFi's networks)."""

    async def __aenter__(self) -> _ListingOnly:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get_vlans(self, site_id: str | None = None) -> Any:
        return LISTED


LISTED = AdapterResult.ok(
    data=[
        {"id": "net-1", "name": "Default", "vlan_id": 1},
        {"id": "net-30", "name": "Cameras", "vlan_id": 30},
    ]
)


@pytest_asyncio.fixture
async def world(db_session) -> Any:
    org = Organization(name="vlan manage", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="office omada",
        site_id=site.id,
        controller_type="omada",
        host="192.0.2.40",
        port=443,
        config={},
    )
    db_session.add(ctrl)
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=f"vm-{uuid4().hex[:8]}",
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()
    return ctrl, site, CurrentUser(user=user, permissions=["*"], scoped=False)


async def _record(
    db_session, ctrl, site, *, external_id=None, meta=None, controller=True
) -> Network:
    net = Network(
        controller_id=ctrl.id if controller else None,
        site_id=site.id,
        external_id=external_id,
        name="cameras",
        vlan_id=30,
        network_metadata=meta or {},
    )
    db_session.add(net)
    await db_session.flush()
    return net


@pytest.fixture
def listing(monkeypatch: pytest.MonkeyPatch):
    def _use(adapter: Any) -> Any:
        if not isinstance(adapter, (_Listing, _ListingOnly)):
            adapter = _Listing(adapter)
        monkeypatch.setattr(ep, "_get_adapter_for_controller", AsyncMock(return_value=adapter))
        return adapter

    _use(LISTED)
    return _use


async def _manage(
    db_session, net, user, ctrl, wanted: str = "net-30", revision: int | None = None
) -> Any:
    return await ep.manage_vlan(
        str(net.id),
        ep.VlanManageRequest(
            controller_id=str(ctrl.id),
            controller_revision=ctrl.reach_revision if revision is None else revision,
            controller_vlan_id=wanted,
        ),
        session=db_session,
        _user=user,
    )


async def test_the_preview_lists_the_controllers_vlans_with_the_tag(
    db_session, world, listing
) -> None:
    ctrl, site, user = world
    net = await _record(
        db_session, ctrl, site, external_id="net-30", meta={vlan_records.NOT_CREATED: True}
    )
    preview = await ep.preview_manage_vlan(str(net.id), session=db_session, _user=user)
    assert preview.managed is False
    assert preview.controller_id == str(ctrl.id)
    assert [(r.id, r.name) for r in preview.controller_vlans] == [("net-30", "Cameras")]
    assert preview.reason is None and preview.reason_code is None


async def test_an_unreadable_list_is_said_so(db_session, world, listing) -> None:
    ctrl, site, user = world
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    listing(RuntimeError("connection reset"))
    preview = await ep.preview_manage_vlan(str(net.id), session=db_session, _user=user)
    assert preview.controller_vlans == [] and "could not be read" in (preview.reason or "")
    assert preview.reason_code == "list_unreadable"
    # Omada answers a failed read with an empty list: never "it has no VLAN 30".
    listing(AdapterResult.ok(data=[]))
    preview = await ep.preview_manage_vlan(str(net.id), session=db_session, _user=user)
    assert "could not be read" in (preview.reason or "")
    assert preview.reason_code == "controller_listed_none"
    listing(AdapterResult.ok(data=[{"id": "net-1", "vlan_id": 1}]))
    preview = await ep.preview_manage_vlan(str(net.id), session=db_session, _user=user)
    assert preview.reason == "The controller has no VLAN 30"
    assert preview.reason_code == "no_matching_vlan"


async def test_a_controller_that_takes_no_vlan_edits_is_not_offered(
    db_session, world, listing
) -> None:
    ctrl, site, user = world
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    listing(_ListingOnly())
    preview = await ep.preview_manage_vlan(str(net.id), session=db_session, _user=user)
    assert preview.controller_vlans == []
    assert preview.reason == "FreeSDN does not send VLAN edits to this controller type"
    assert preview.reason_code == "type_not_managed"
    with pytest.raises(HTTPException) as refused:
        await _manage(db_session, net, user, ctrl)
    assert refused.value.status_code == 409
    await db_session.refresh(net)
    assert not vlan_records.reaches_controller(net)


async def test_confirming_sends_the_records_next_edit_to_that_vlan(
    db_session, world, listing, monkeypatch
) -> None:
    ctrl, site, user = world
    adapter = listing(LISTED)
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True, "x": 1})
    assert not vlan_records.reaches_controller(net)
    out = await _manage(db_session, net, user, ctrl)
    assert out.id == str(net.id)
    await db_session.refresh(net)
    assert net.external_id == "net-30"
    assert net.network_metadata == {"x": 1}

    async def straight(_db: Any, **kwargs: Any) -> Any:
        return await kwargs["perform"]()

    monkeypatch.setattr(ep, "write_through_staging", straight)
    edited = await ep.update_vlan(
        str(net.id), ep.VlanUpdate(name="cams"), session=db_session, _user=user
    )
    assert edited.controller_synced is True and edited.controller_warning_code is None
    assert [vlan_id for vlan_id, _changes in adapter.updates] == ["net-30"]


async def test_a_record_with_no_controller_takes_its_sites_one(db_session, world, listing) -> None:
    ctrl, site, user = world
    net = await _record(
        db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True}, controller=False
    )
    preview = await ep.preview_manage_vlan(str(net.id), session=db_session, _user=user)
    assert preview.controller_id == str(ctrl.id)
    await _manage(db_session, net, user, ctrl)
    await db_session.refresh(net)
    assert (net.controller_id, net.external_id) == (ctrl.id, "net-30")
    assert vlan_records.reaches_controller(net)


async def test_another_controller_than_the_preview_showed_is_refused(
    db_session, world, listing
) -> None:
    ctrl, site, user = world
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    # Another controller, as if the site's controller was replaced after the preview.
    elsewhere = Controller(
        name="other",
        site_id=site.id,
        controller_type="omada",
        host="192.0.2.41",
        port=443,
        config={},
    )
    db_session.add(elsewhere)
    await db_session.flush()
    with pytest.raises(HTTPException) as refused:
        await _manage(db_session, net, user, elsewhere)
    assert refused.value.status_code == 409 and "open it again" in refused.value.detail
    await db_session.refresh(net)
    assert not vlan_records.reaches_controller(net)


async def test_an_id_the_controller_does_not_list_with_the_tag_is_refused(
    db_session, world, listing
) -> None:
    ctrl, site, user = world
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    for wanted in ("net-1", "net-99"):
        with pytest.raises(HTTPException) as refused:
            await _manage(db_session, net, user, ctrl, wanted)
        assert refused.value.status_code == 409
    await db_session.refresh(net)
    assert not vlan_records.reaches_controller(net)


@pytest.mark.parametrize(
    "holder",
    [
        # by the VLAN's id
        {"external_id": "net-30", "meta": {"id": "net-30"}},
        # by its tag: FreeSDN created it and the id was not read back
        {"external_id": None, "meta": {vlan_records.CREATED: True}},
        # by its tag, with no controller: it goes to the site's one controller
        {"external_id": None, "meta": {vlan_records.CREATED: True}, "controller": False},
        # by the id, with no controller
        {"external_id": "net-30", "meta": {"id": "net-30"}, "controller": False},
    ],
)
async def test_a_vlan_another_record_already_changes_is_refused(
    db_session, world, listing, holder
) -> None:
    ctrl, site, user = world
    await _record(db_session, ctrl, site, **holder)
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    with pytest.raises(HTTPException) as refused:
        await _manage(db_session, net, user, ctrl)
    assert refused.value.status_code == 409
    assert "edit that one" in refused.value.detail


async def test_a_record_that_stays_in_freesdn_does_not_hold_the_vlan(
    db_session, world, listing
) -> None:
    ctrl, site, user = world
    await _record(
        db_session, ctrl, site, external_id="net-30", meta={vlan_records.NOT_CREATED: True}
    )
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    await _manage(db_session, net, user, ctrl)
    await db_session.refresh(net)
    assert vlan_records.reaches_controller(net)


async def test_an_edit_and_a_delete_that_stay_in_freesdn_say_so_by_code(
    db_session, world, monkeypatch
) -> None:
    """A client offers the step by the code, not by the English warning."""
    ctrl, site, user = world
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    await db_session.commit()
    out = await ep.update_vlan(
        str(net.id), ep.VlanUpdate(name="cams"), session=db_session, _user=user
    )
    assert out.controller_synced is False
    assert out.controller_warning_code == "not_created_by_freesdn"
    answer = await ep.delete_vlan(str(net.id), local_only=False, session=db_session, _user=user)
    assert answer["controller_warning_code"] == "not_created_by_freesdn"


@pytest.mark.parametrize("stamped_first", [True, False])
async def test_a_sync_updates_the_record_that_may_change_the_vlan(
    db_session, world, stamped_first
) -> None:
    ctrl, site, _user = world
    if stamped_first:
        stamped = await _record(
            db_session, ctrl, site, external_id="net-30", meta={vlan_records.NOT_CREATED: True}
        )
        real = await _record(db_session, ctrl, site, external_id="net-30", meta={"id": "net-30"})
    else:
        real = await _record(db_session, ctrl, site, external_id="net-30", meta={"id": "net-30"})
        stamped = await _record(
            db_session, ctrl, site, external_id="net-30", meta={vlan_records.NOT_CREATED: True}
        )
    listed = [{"id": "net-30", "name": "Cameras renamed", "vlan_id": 30}]
    await controller_sync._sync_networks(db_session, _Listing(listed), ctrl, site.id)
    await db_session.refresh(real)
    await db_session.refresh(stamped)
    assert real.name == "Cameras renamed"
    assert stamped.name == "cameras"
    assert vlan_records.not_created(stamped)


async def test_a_controller_pointed_elsewhere_since_the_preview_is_refused(
    db_session, world, listing
) -> None:
    ctrl, site, user = world
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    preview = await ep.preview_manage_vlan(str(net.id), session=db_session, _user=user)
    assert preview.controller_revision == ctrl.reach_revision
    with pytest.raises(HTTPException) as refused:
        await _manage(db_session, net, user, ctrl, revision=ctrl.reach_revision + 1)
    assert refused.value.status_code == 409 and "settings changed" in refused.value.detail
    await db_session.refresh(net)
    assert not vlan_records.reaches_controller(net)


async def test_a_record_with_no_controller_at_a_site_with_two_holds_nothing(
    db_session, world, listing
) -> None:
    """Its edits go nowhere (the site's controller is not clear), so it does not keep
    the VLAN from a record that names this controller."""
    ctrl, site, user = world
    db_session.add(
        Controller(
            name="second",
            site_id=site.id,
            controller_type="omada",
            host="192.0.2.42",
            port=443,
            config={},
        )
    )
    await _record(
        db_session, ctrl, site, external_id="net-30", meta={"id": "net-30"}, controller=False
    )
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    await _manage(db_session, net, user, ctrl)
    await db_session.refresh(net)
    assert vlan_records.reaches_controller(net)


async def test_an_empty_id_is_read_as_no_id(db_session, world, listing) -> None:
    ctrl, site, user = world
    await _record(db_session, ctrl, site, external_id="", meta={vlan_records.CREATED: True})
    net = await _record(db_session, ctrl, site, meta={vlan_records.NOT_CREATED: True})
    with pytest.raises(HTTPException) as refused:
        await _manage(db_session, net, user, ctrl)
    assert refused.value.status_code == 409


async def test_a_create_whose_vlan_another_record_was_given_stays_in_freesdn(
    db_session, world, monkeypatch
) -> None:
    """A step confirmed while the create was sent keeps the VLAN: one record changes
    it."""
    ctrl, site, _user = world
    await _record(db_session, ctrl, site, external_id="net-30", meta={})
    made = await _record(db_session, ctrl, site)

    class _Creating(_Listing):
        async def create_vlan(self, *args: Any, **kwargs: Any) -> AdapterResult:
            return AdapterResult.ok({"id": "net-30"})

    async def straight(_db: Any, **kwargs: Any) -> Any:
        return await kwargs["perform"]()

    monkeypatch.setattr(
        ep, "_get_adapter_for_controller", AsyncMock(return_value=_Creating(LISTED))
    )
    monkeypatch.setattr(ep, "write_through_staging", straight)
    out = await ep._push_vlan_to_controller(db_session, made, "create")
    assert out["controller_synced"] is True
    assert made.external_id == "net-30"
    assert vlan_records.not_created(made)


async def test_a_create_no_other_record_holds_keeps_its_vlan(
    db_session, world, monkeypatch
) -> None:
    ctrl, site, _user = world
    made = await _record(db_session, ctrl, site)

    class _Creating(_Listing):
        async def create_vlan(self, *args: Any, **kwargs: Any) -> AdapterResult:
            return AdapterResult.ok({"id": "net-30"})

    async def straight(_db: Any, **kwargs: Any) -> Any:
        return await kwargs["perform"]()

    monkeypatch.setattr(
        ep, "_get_adapter_for_controller", AsyncMock(return_value=_Creating(LISTED))
    )
    monkeypatch.setattr(ep, "write_through_staging", straight)
    await ep._push_vlan_to_controller(db_session, made, "create")
    assert made.external_id == "net-30"
    assert vlan_records.reaches_controller(made)


async def test_a_sync_holds_the_controllers_vlan_lock_to_its_commit(db_session, world) -> None:
    """The step's ownership check and a sync's import never interleave (D4)."""
    ctrl, site, _user = world
    listed = [{"id": "net-30", "name": "Cameras", "vlan_id": 30}]
    await controller_sync._sync_networks(db_session, _Listing(listed), ctrl, site.id)
    held = await db_session.scalar(
        text(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
            "AND pid = pg_backend_pid() AND classid = CAST(:space AS oid) "
            "AND objid = CAST(hashtext(:key) AS oid)"
        ),
        {"space": vlan_records.LOCK_SPACE, "key": str(ctrl.id)},
    )
    assert held == 1
