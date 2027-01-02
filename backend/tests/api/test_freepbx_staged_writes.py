# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Tests for the FreePBX staged-write vertical (Phase 1: extensions).

Two layers, both fast + offline:

* **Adapter gate** — ``FreePBXAdapter.{create,update,delete}_extension`` must
  enforce the read-only + force dual-gate before any transport call.
* **Service applier** — ``FreePBXExtensionsService.build_applier`` must map
  ``(feature, operation)`` to the right adapter method WITH ``force=True``
  (it only runs inside ``apply_change`` after the env-lock gate has passed),
  and surface a failed ``AdapterResult`` as a 502. ``stage_change`` must
  reject features outside the ``pbx.extension.*`` allowlist.

No DB or network: the applier's controller/client resolution is monkeypatched
to a recording fake adapter.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.base import AdapterResult
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.services.adapter_freepbx_extensions import FreePBXExtensionsService

DESK = "from-did-direct,201,1"

# ── Adapter dual-gate ───────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_adapter_extension_writes_blocked_in_read_only_without_force():
    """read-only + force=False ⇒ refused before any transport call."""
    adapter = FreePBXAdapter(
        host="pbx.example.test", username="admin", password="x", read_only=True
    )
    for coro in (
        adapter.create_extension("100", {"name": "X"}, force=False),
        adapter.update_extension("100", {"name": "X"}, force=False),
        adapter.delete_extension("100", force=False),
    ):
        res = await coro
        assert res.success is False
        assert "read-only" in (res.error or "").lower()


@pytest.mark.asyncio
async def test_adapter_extension_writes_pass_gate_in_staged_apply():
    """read-only + inside the staged-apply window ⇒ gate passes; the NEXT check
    (REST API availability) is what stops it, proving the gate is not the
    blocker. (force alone no longer passes it, since 26.12.0.)"""
    adapter = FreePBXAdapter(
        host="pbx.example.test", username="admin", password="x", read_only=True
    )
    with apply_window():
        res = await adapter.update_extension("100", {"name": "X"}, force=True)
    assert res.success is False
    # Past the read-only gate now — fails on transport availability instead.
    assert "read-only" not in (res.error or "").lower()
    assert "REST API" in (res.error or "")


# ── Service applier dispatch ────────────────────────────────────────────


class _RecordingAdapter:
    """Stands in for a connected FreePBXAdapter; records write calls."""

    def __init__(self, *, fail: bool = False):
        self.calls: list[tuple] = []
        self._fail = fail

    async def create_extension(self, ext_number, data, *, force=False):
        self.calls.append(("create", ext_number, data, force))
        return self._result("created")

    async def update_extension(self, ext_number, data, *, force=False):
        self.calls.append(("update", ext_number, data, force))
        return self._result("updated")

    async def delete_extension(self, ext_number, *, force=False):
        self.calls.append(("delete", ext_number, force))
        return self._result("deleted")

    def _result(self, msg):
        if self._fail:
            return AdapterResult.fail(error="freepbx rejected the change")
        return AdapterResult.ok(data={"ok": True}, message=msg)


def _service_with_fake_adapter(fake: _RecordingAdapter) -> FreePBXExtensionsService:
    svc = FreePBXExtensionsService(db=None)  # db unused on the applier path

    async def _fake_get_controller(controller_id, organization_id):
        return SimpleNamespace(id=controller_id, controller_type="freepbx")

    async def _fake_get_client(controller):
        return fake

    svc._get_controller = _fake_get_controller  # type: ignore[assignment]
    svc._get_client = _fake_get_client  # type: ignore[assignment]
    return svc


def _change(feature: str, *, target_id=None, payload=None):
    return SimpleNamespace(
        feature=feature,
        operation=feature.rsplit(".", 1)[-1],
        payload=payload or {},
        target_id=target_id,
        controller_id="11111111-1111-1111-1111-111111111111",
        organization_id="22222222-2222-2222-2222-222222222222",
    )


@pytest.mark.asyncio
async def test_applier_update_calls_adapter_with_force():
    fake = _RecordingAdapter()
    svc = _service_with_fake_adapter(fake)
    applier = svc.build_applier(
        _change("pbx.extension.update", target_id="100", payload={"name": "New"})
    )
    await applier(_change("pbx.extension.update", target_id="100", payload={"name": "New"}))
    assert fake.calls == [("update", "100", {"name": "New"}, True)]


@pytest.mark.asyncio
async def test_applier_create_and_delete_pass_force():
    fake = _RecordingAdapter()
    svc = _service_with_fake_adapter(fake)
    await svc.build_applier(
        _change("pbx.extension.create", target_id="200", payload={"name": "C"})
    )(_change("pbx.extension.create", target_id="200", payload={"name": "C"}))
    await svc.build_applier(_change("pbx.extension.delete", target_id="200"))(
        _change("pbx.extension.delete", target_id="200")
    )
    ops = [c[0] for c in fake.calls]
    assert ops == ["create", "delete"]
    assert all(c[-1] is True for c in fake.calls)  # force=True on every write


@pytest.mark.asyncio
async def test_applier_surfaces_failure_as_502():
    fake = _RecordingAdapter(fail=True)
    svc = _service_with_fake_adapter(fake)
    applier = svc.build_applier(_change("pbx.extension.update", target_id="100"))
    with pytest.raises(HTTPException) as ei:
        await applier(_change("pbx.extension.update", target_id="100"))
    assert ei.value.status_code == 502


@pytest.mark.asyncio
async def test_stage_change_rejects_non_extension_feature():
    svc = FreePBXExtensionsService(db=None)
    with pytest.raises(HTTPException) as ei:
        await svc.stage_change(
            feature="pbx.trunk.delete",
            operation="delete",
            payload={},
            controller_id="11111111-1111-1111-1111-111111111111",
            organization_id="22222222-2222-2222-2222-222222222222",
            target_id="9",
        )
    assert ei.value.status_code == 400


# ── Fan-out: every feature's applier passes force=True ──────────────────


class _GenericRecorder:
    """Records every async method call (name, args, kwargs)."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    async def disconnect(self) -> None:
        """Every change closes its connection (E1496); no call to the PBX."""

    def __getattr__(self, name: str):
        async def _rec(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return AdapterResult.ok(data={"ok": True})

        return _rec


def _const_async(val):
    async def _f(*a, **k):
        return val

    return _f


# (module, class, feature, expected adapter method, target_id)
_FANOUT = [
    (
        "app.services.adapter_freepbx_trunks",
        "FreePBXTrunksService",
        "pbx.trunk.update",
        "update_trunk",
        "t1",
    ),
    (
        "app.services.adapter_freepbx_ring_groups",
        "FreePBXRingGroupsService",
        "pbx.ring_group.update",
        "update_ring_group",
        "600",
    ),
    (
        "app.services.adapter_freepbx_queues",
        "FreePBXQueuesService",
        "pbx.queue.update",
        "update_queue",
        "700",
    ),
    ("app.services.adapter_freepbx_ivr", "FreePBXIVRService", "pbx.ivr.update", "update_ivr", "1"),
    (
        "app.services.adapter_freepbx_inbound_routes",
        "FreePBXInboundRoutesService",
        "pbx.inbound_route.update",
        "update_did",
        "5",
    ),
]


@pytest.mark.parametrize("module,cls_name,feature,method,target", _FANOUT)
@pytest.mark.asyncio
async def test_fanout_applier_passes_force(module, cls_name, feature, method, target):
    """Each feature's build_applier dispatches update -> the right adapter
    method with force=True (the env-lock half of the dual-gate is already
    cleared by apply_change before the applier runs)."""
    import importlib

    service_cls = getattr(importlib.import_module(module), cls_name)
    rec = _GenericRecorder()
    svc = service_cls(db=None)
    svc._get_controller = _const_async(SimpleNamespace(id=target, controller_type="freepbx"))
    svc._get_client = _const_async(rec)

    change = _change(feature, target_id=target, payload={"x": 1})
    await svc.build_applier(change)(change)

    assert rec.calls, "applier made no adapter call"
    name, args, kwargs = rec.calls[-1]
    assert name == method, f"{cls_name} called {name}, expected {method}"
    assert kwargs.get("force") is True, f"{cls_name}.{name} not called with force=True"


@pytest.mark.parametrize("module,cls_name,feature,method,target", _FANOUT)
@pytest.mark.asyncio
async def test_fanout_stage_rejects_foreign_feature(module, cls_name, feature, method, target):
    """Each service's stage_change rejects a feature outside its allowlist."""
    import importlib

    service_cls = getattr(importlib.import_module(module), cls_name)
    svc = service_cls(db=None)
    with pytest.raises(HTTPException) as ei:
        await svc.stage_change(
            feature="pbx.extension.delete",  # foreign to every non-extension svc
            operation="delete",
            payload={},
            controller_id="11111111-1111-1111-1111-111111111111",
            organization_id="22222222-2222-2222-2222-222222222222",
            target_id="9",
        )
    assert ei.value.status_code == 400


# ── Every config-write adapter method honours the read-only + force gate ──

# (adapter method name, positional args excluding force)
_GATED_WRITE_METHODS = [
    ("create_extension", ("100", {})),
    ("update_extension", ("100", {})),
    ("delete_extension", ("100",)),
    ("create_trunk", ({},)),
    ("update_trunk", ("1", {})),
    ("delete_trunk", ("1",)),
    ("create_ring_group", ({},)),
    ("update_ring_group", ("600", {})),
    ("delete_ring_group", ("600",)),
    ("create_queue", ({},)),
    ("update_queue", ("700", {})),
    ("delete_queue", ("700",)),
    ("create_ivr", ({},)),
    ("update_ivr", ("1", {})),
    ("delete_ivr", ("1",)),
    ("create_did", ({},)),
    ("update_did", ("5", {})),
    ("delete_did", ("5",)),
    # Live AMI queue-member writes — must honour the same read-only gate.
    ("queue_add_member", ("700", "SIP/100")),
    ("queue_remove_member", ("700", "SIP/100")),
    ("queue_pause_member", ("700", "SIP/100")),
]


@pytest.mark.parametrize("method,args", _GATED_WRITE_METHODS)
@pytest.mark.asyncio
async def test_every_config_write_is_dual_gated(method, args):
    """Every FreePBX write adapter method refuses in read-only mode without
    force. Config writes are also refused WITH force outside a staged apply
    (26.12.0) and pass the gate inside one (failing later on transport). Live
    queue-member state too (decided 2026-12-12: it used to pass with force alone).
    Locks in the gating across all 6 features."""
    adapter = FreePBXAdapter(
        host="pbx.example.test", username="admin", password="x", read_only=True
    )

    blocked = await getattr(adapter, method)(*args, force=False)
    assert blocked.success is False
    assert "read-only" in (blocked.error or "").lower(), f"{method} not gated"

    forced = await getattr(adapter, method)(*args, force=True)
    assert "read-only" in (forced.error or "").lower(), f"{method}: force lifted read-only"
    with apply_window():
        passed = await getattr(adapter, method)(*args, force=True)
    if method.startswith("queue_"):
        # Live queue-member state is never part of a staged apply: an apply window
        # does not open it (S6).
        assert "read-only" in (passed.error or "").lower(), f"{method}: a window opened it"
        return
    assert passed.success is False  # no live transport in the test
    assert "read-only" not in (passed.error or "").lower(), f"{method} gate not bypassable by force"


# ── Inbound-route (DID) composite-id reconstruction ──────────────────────
#
# FreePBX keys an inbound route by (extension, cidnum) and exposes it as the
# single id "{extension}/{cidnum}". That "/" is rejected by the shared
# staging id-validator (slashes are banned because some vendors interpolate
# target_id into a URL path). So the UI/API stage the slash-free extension as
# target_id and carry cidnum in the payload; the applier rebuilds the
# composite. These tests lock in that contract — a live verification against
# pbx.example.test first surfaced the validator rejecting "9995550199/".

from app.services.adapter_freepbx_inbound_routes import (  # noqa: E402
    FreePBXInboundRoutesService,
)


@pytest.mark.parametrize(
    "target,cidnum,expected",
    [
        ("9995550199", "", "9995550199/"),
        ("9995550199", None, "9995550199/"),
        ("15551234", "8005551212", "15551234/8005551212"),
        ("9995550199/", "ignored", "9995550199/"),  # already composite -> pass through
    ],
)
def test_inbound_route_id_reconstruction(target, cidnum, expected):
    assert FreePBXInboundRoutesService._route_id(target, cidnum) == expected


def test_inbound_route_raw_id_rejected_by_staging_validator():
    """Documents WHY reconstruction exists: the raw FreePBX 'ext/cid' id is
    rejected by the shared staging id-validator, so it can never be the
    target_id — the slash-free extension is staged instead."""
    from app.adapters.validation import validate_id

    with pytest.raises(HTTPException) as ei:
        validate_id("9995550199/", label="target_id")
    assert ei.value.status_code == 400
    assert validate_id("9995550199", label="target_id") == "9995550199"


@pytest.mark.asyncio
async def test_inbound_route_delete_rebuilds_composite_id():
    """Delete applier rebuilds 'ext/' from a slash-free target + empty cid."""
    rec = _GenericRecorder()
    svc = FreePBXInboundRoutesService(db=None)
    svc._get_controller = _const_async(SimpleNamespace(id="x", controller_type="freepbx"))
    svc._get_client = _const_async(rec)

    change = _change("pbx.inbound_route.delete", target_id="9995550199", payload={"cidnum": ""})
    await svc.build_applier(change)(change)

    name, args, kwargs = rec.calls[-1]
    assert name == "delete_did"
    assert args == ("9995550199/",)
    assert kwargs.get("force") is True


@pytest.mark.asyncio
async def test_inbound_route_delete_rebuilds_composite_with_cidnum():
    """Delete applier joins extension + cidnum into 'ext/cid'."""
    rec = _GenericRecorder()
    svc = FreePBXInboundRoutesService(db=None)
    svc._get_controller = _const_async(SimpleNamespace(id="x", controller_type="freepbx"))
    svc._get_client = _const_async(rec)

    change = _change(
        "pbx.inbound_route.delete", target_id="15551234", payload={"cidnum": "8005551212"}
    )
    await svc.build_applier(change)(change)

    name, args, kwargs = rec.calls[-1]
    assert name == "delete_did"
    assert args == ("15551234/8005551212",)
    assert kwargs.get("force") is True


class _RoutesPbx(_GenericRecorder):
    """Lists the route for any number next to one that has the caller's number."""

    async def list_dids(self) -> AdapterResult:
        return AdapterResult.ok(
            [
                {"id": "5550107911/", "extension": "5550107911", "cidnum": ""},
                {"id": "any-with-cid", "extension": "", "cidnum": "5551"},
                {"id": "any-any", "extension": "", "cidnum": ""},
            ]
        )


def _routes_service(rec) -> FreePBXInboundRoutesService:
    svc = FreePBXInboundRoutesService(db=None)
    svc._get_controller = _const_async(SimpleNamespace(id="x", controller_type="freepbx"))
    svc._get_client = _const_async(rec)
    return svc


@pytest.mark.parametrize(
    ("payload", "deleted"),
    [
        ({"extension": "", "cidnum": ""}, "any-any"),
        ({"extension": ""}, "any-any"),
        ({"extension": "", "cidnum": "5551"}, "any-with-cid"),
    ],
)
async def test_the_route_without_a_did_is_deleted_by_the_pbx_own_id(payload, deleted):
    """E441: it was staged and always refused at apply. The id comes from FreePBX's list."""
    rec = _RoutesPbx()
    svc = _routes_service(rec)
    kept, target = svc.prepare_staged_change(
        feature="pbx.inbound_route.delete", operation="delete", payload=payload, target_id=None
    )
    change = _change("pbx.inbound_route.delete", target_id=target, payload=kept)

    await svc.build_applier(change)(change)

    assert rec.calls == [("delete_did", (deleted,), {"force": True})]


async def test_a_route_the_pbx_does_not_list_deletes_nothing():
    rec = _RoutesPbx()
    svc = _routes_service(rec)
    change = _change("pbx.inbound_route.delete", payload={"extension": "", "cidnum": "9999"})
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 404 and rec.calls == []


@pytest.mark.parametrize(
    ("operation", "payload"),
    [
        ("delete", {}),
        ("delete", {"cidnum": ""}),
        ("delete", {"extension": None}),
        ("update", {"description": "x", "destination": DESK}),
        ("update", {"extension": None, "destination": DESK}),
    ],
)
async def test_a_route_change_that_names_no_route_is_refused_when_staged(operation, payload):
    """E441: it was recorded and reviewed, then always failed at apply. A change that only
    lacks its target never becomes the route for any number."""
    svc = _routes_service(rec := _RoutesPbx())
    with pytest.raises(HTTPException) as refused:
        await svc.stage_change(
            feature=f"pbx.inbound_route.{operation}",
            operation=operation,
            payload=payload,
            controller_id="11111111-1111-1111-1111-111111111111",
            organization_id="22222222-2222-2222-2222-222222222222",
        )
    assert refused.value.status_code == 400
    assert "nothing was staged" in refused.value.detail.lower()
    change = _change(f"pbx.inbound_route.{operation}", payload=payload)
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400
    assert rec.calls == []


DESK_ROUTE = {"destination": DESK, "description": "Night"}


@pytest.mark.parametrize(
    ("payload", "route"),
    [
        ({"extension": "", **DESK_ROUTE}, "/"),
        ({"extension": "", "old_cidnum": "5551", **DESK_ROUTE}, "/5551"),
    ],
)
async def test_the_route_without_a_did_can_be_changed(payload, route):
    """E441: FreePBX's id of it is "/" and its caller ID. It was refused."""
    svc = _routes_service(rec := _RoutesPbx())
    kept, target = svc.prepare_staged_change(
        feature="pbx.inbound_route.update", operation="update", payload=payload, target_id=None
    )
    change = _change("pbx.inbound_route.update", target_id=target, payload=kept)
    await svc.build_applier(change)(change)
    assert rec.calls == [("update_did", (route, payload), {"force": True})]


async def test_a_route_change_without_its_destination_is_refused_when_staged():
    """E580: FreePBX's API does not show the destination as it takes it, so it cannot be
    kept: the change was recorded, reviewed and could only fail."""
    svc = _routes_service(_RoutesPbx())
    with pytest.raises(HTTPException) as refused:
        svc.prepare_staged_change(
            feature="pbx.inbound_route.update",
            operation="update",
            payload={"description": "x"},
            target_id="5550107911",
        )
    assert refused.value.status_code == 400 and "destination" in refused.value.detail


@pytest.mark.parametrize("notes", [None, "Asked for by the desk."])
async def test_a_route_change_says_what_it_cannot_keep(notes):
    """E580: the indication zone is neither shown nor taken by FreePBX's API."""
    svc = _routes_service(_RoutesPbx())
    svc._stage = AsyncMock()  # type: ignore[method-assign]
    for operation in ("update", "delete"):
        await svc.stage_change(
            feature=f"pbx.inbound_route.{operation}",
            operation=operation,
            payload=DESK_ROUTE,
            controller_id="11111111-1111-1111-1111-111111111111",
            organization_id="22222222-2222-2222-2222-222222222222",
            target_id="5550107911",
            notes=notes,
        )
    update, delete = (call.kwargs["notes"] for call in svc._stage.await_args_list)
    assert "indication zone" in update and update.startswith(notes or "FreePBX")
    assert delete == notes


@pytest.mark.parametrize(
    ("code", "status"),
    [("INVALID_CONFIG", 422), ("NOT_FOUND", 404), ("CONFLICT", 409), (None, 502)],
)
@pytest.mark.parametrize(
    ("kind", "feature", "target"),
    [
        ("inbound_route", "pbx.inbound_route.update", "5550107911"),
        ("extension", "pbx.extension.update", "7921"),
    ],
)
async def test_a_change_freesdn_refused_is_no_pbx_failure(kind, feature, target, code, status):
    """E580, E587: a taken route or an extension FreeSDN does not touch was a 502."""

    class _Refuses:
        async def update_did(self, *_a, **_k) -> AdapterResult:
            return AdapterResult.fail("the reason", error_code=code)

        update_extension = update_did

    svc = _pbx_service(kind, _Refuses())
    change = _change(feature, target_id=target, payload=dict(DESK_ROUTE))
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert (refused.value.status_code, refused.value.detail) == (status, "the reason")


@pytest.mark.parametrize("field", ["tech", "email", "maxcontacts", "callerid", "umenable"])
async def test_an_extension_field_that_would_reset_it_is_refused_when_staged(field):
    """E587: only the FreePBX call that makes the extension again sets it."""
    with pytest.raises(HTTPException) as refused:
        # db=None: anything recorded would crash, so the refusal comes first.
        await FreePBXExtensionsService(db=None).stage_change(
            feature="pbx.extension.update",
            operation="update",
            payload={"name": "Lobby", field: "1"},
            controller_id="11111111-1111-1111-1111-111111111111",
            organization_id="22222222-2222-2222-2222-222222222222",
            target_id="7921",
        )
    assert refused.value.status_code == 400
    assert "Nothing was sent" in refused.value.detail


@pytest.mark.parametrize(
    "module,cls_name,entity,what",
    [
        ("app.services.adapter_freepbx_trunks", "FreePBXTrunksService", "trunk", "trunks"),
        ("app.services.adapter_freepbx_queues", "FreePBXQueuesService", "queue", "queues"),
        ("app.services.adapter_freepbx_ivr", "FreePBXIVRService", "ivr", "IVR menus"),
    ],
)
@pytest.mark.parametrize("operation", ["create", "update", "delete"])
@pytest.mark.asyncio
async def test_a_change_freepbx_cannot_make_is_refused_when_staged(
    module, cls_name, entity, what, operation
):
    """FreePBX's API writes extensions, ring groups and inbound routes only. A trunk,
    queue or IVR change used to be staged and reviewed, then failed at apply; it is
    refused before anything is recorded (``db=None``: a recording would crash)."""
    import importlib

    service_cls = getattr(importlib.import_module(module), cls_name)
    with pytest.raises(HTTPException) as ei:
        await service_cls(db=None).stage_change(
            feature=f"pbx.{entity}.{operation}",
            operation=operation,
            payload={"name": "x"},
            controller_id="11111111-1111-1111-1111-111111111111",
            organization_id="22222222-2222-2222-2222-222222222222",
            target_id="1",
        )
    assert ei.value.status_code == 400
    assert f"FreePBX's API has no way to change {what}" in ei.value.detail


# ── E567: emergency calling settings ─────────────────────────────────────────


def _pbx_service(entity: str, rec) -> object:
    from app.services.adapter_freepbx_ring_groups import FreePBXRingGroupsService

    svc = {
        "extension": FreePBXExtensionsService,
        "ring_group": FreePBXRingGroupsService,
        "inbound_route": FreePBXInboundRoutesService,
    }[entity](db=None)
    svc._get_controller = _const_async(SimpleNamespace(id="x", controller_type="freepbx"))
    svc._get_client = _const_async(rec)
    return svc


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize("entity", ["extension", "ring_group", "inbound_route"])
@pytest.mark.parametrize(
    "named",
    [
        {"emergencycid": "5550100"},
        {"emergencyCid": ""},
        {"emergency_cid": None},
        {"Emergency-CID": "5550100"},
        {"settings": {"emergency_cid": "5550100"}},
        {"rows": [{"e911_number": "5550100"}]},
    ],
)
async def test_a_change_naming_an_emergency_setting_is_refused(entity, operation, named):
    """E567: it was staged, and at apply FreePBX got the emergency caller ID. Refused when
    staged (``db=None``: a recording would crash), and at apply for a change staged before,
    whole: the PBX is not contacted."""
    rec = _GenericRecorder()
    svc = _pbx_service(entity, rec)
    change = _change(
        f"pbx.{entity}.{operation}", target_id="600", payload={"name": "Lobby", **named}
    )

    with pytest.raises(HTTPException) as staged:
        await svc.stage_change(
            feature=change.feature,
            operation=operation,
            payload=change.payload,
            controller_id=change.controller_id,
            organization_id=change.organization_id,
            target_id="600",
        )
    with pytest.raises(HTTPException) as applied:
        await svc.build_applier(change)(change)

    for refused in (staged, applied):
        assert refused.value.status_code == 422
        assert "never changes emergency calling settings" in refused.value.detail
    assert rec.calls == []


@pytest.mark.parametrize("operation", ["create", "update"])
async def test_switching_an_extension_off_is_refused(operation):
    """E204: FreePBX has no such switch. The staged change left the field out and read
    applied; the extension route refuses it already."""
    rec = _GenericRecorder()
    svc = _pbx_service("extension", rec)
    change = _change(
        f"pbx.extension.{operation}", target_id="201", payload={"name": "x", "is_active": False}
    )
    with pytest.raises(HTTPException) as staged:
        await svc.stage_change(
            feature=change.feature,
            operation=operation,
            payload=change.payload,
            controller_id=change.controller_id,
            organization_id=change.organization_id,
            target_id="201",
        )
    with pytest.raises(HTTPException) as applied:
        await svc.build_applier(change)(change)
    assert (staged.value.status_code, applied.value.status_code) == (400, 400)
    assert "cannot switch an extension off" in staged.value.detail
    assert rec.calls == []


async def test_a_routes_new_caller_id_needs_the_one_it_has():
    """E203: without it the change went to the DID's route without a caller ID."""
    rec = _GenericRecorder()
    svc = _pbx_service("inbound_route", rec)
    change = _change("pbx.inbound_route.update", target_id="5550107911", payload={"cidnum": "5551"})
    with pytest.raises(HTTPException) as staged:
        svc.prepare_staged_change(
            feature=change.feature,
            operation="update",
            payload=change.payload,
            target_id="5550107911",
        )
    with pytest.raises(HTTPException) as applied:
        await svc.build_applier(change)(change)
    assert (staged.value.status_code, applied.value.status_code) == (400, 400)
    assert "old_cidnum" in staged.value.detail and rec.calls == []

    for target, old, route in (
        ("5550107911", {"old_cidnum": ""}, "5550107911/"),
        ("5550107911", {"old_cidnum": "5550"}, "5550107911/5550"),
        ("5550107911/5550", {}, "5550107911/5550"),
    ):
        change = _change(
            "pbx.inbound_route.update",
            target_id=target,
            payload={"cidnum": "5551", "destination": DESK, **old},
        )
        await svc.build_applier(change)(change)
        assert rec.calls[-1][1][0] == route


async def test_the_controller_paired_with_a_pbx_is_never_polled():
    """The FK row a staged PBX write creates carries no login, so the controller
    health check must skip it: polled, it logged in to the PBX with no credentials
    every few minutes and marked the PBX unreachable (lab, 2026-12-08)."""
    from unittest.mock import AsyncMock, MagicMock
    from uuid import uuid4

    db = MagicMock()
    db.get = AsyncMock(return_value=None)
    db.flush = AsyncMock()
    svc = FreePBXExtensionsService(db=db)
    pbx = SimpleNamespace(
        id=uuid4(),
        site_id=uuid4(),
        name="lab-freepbx",
        ip_address="10.0.0.16",
        api_port=443,
        tls_verify_disabled_acknowledged=False,
    )

    ctrl = await svc._auto_pair_controller_for_pbx(pbx)

    db.add.assert_called_once_with(ctrl)
    assert ctrl.id == pbx.id
    assert ctrl.sync_enabled is False
    assert ctrl.config == {"paired_from": "voip.pbx"}
