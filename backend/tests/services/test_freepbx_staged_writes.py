# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreePBX services refuse at stage time a change their applier cannot apply.

Each service checked the feature (``pbx.extension.create`` ...) but never the operation,
and the stage helper never ran the shared stage-time check: ``pbx.extension.create``
staged as ``delete`` was recorded, then applied as a create. Each service now declares
its apply table, and ``FreePBXServiceBase._stage`` refuses a pair outside it before the
PBX is looked up. IVR menus, queues and trunks have an empty table: FreePBX's API cannot
write them, and their ``stage_change`` refuses every change, saying why.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.freepbx.adapter import FreePBXAdapter
from app.services import (
    adapter_freepbx_extensions,
    adapter_freepbx_inbound_routes,
    adapter_freepbx_ivr,
    adapter_freepbx_queues,
    adapter_freepbx_ring_groups,
    adapter_freepbx_trunks,
)

MODULES = [
    (adapter_freepbx_extensions, "FreePBXExtensionsService"),
    (adapter_freepbx_inbound_routes, "FreePBXInboundRoutesService"),
    (adapter_freepbx_ivr, "FreePBXIVRService"),
    (adapter_freepbx_queues, "FreePBXQueuesService"),
    (adapter_freepbx_ring_groups, "FreePBXRingGroupsService"),
    (adapter_freepbx_trunks, "FreePBXTrunksService"),
]
SERVICES = [(getattr(mod, name), mod) for mod, name in MODULES]
WRITABLE = {"FreePBXExtensionsService", "FreePBXInboundRoutesService", "FreePBXRingGroupsService"}
ENTRIES = [
    (cls, feature, operation, method)
    for cls, mod in SERVICES
    for (feature, operation), method in getattr(mod, "_APPLY", {}).items()
]

# What the PBX page stages (frontend/src/pages/voip/PBXDetailPage.tsx).
UI_PAIRS = [
    ("pbx.extension.create", "create"),
    ("pbx.extension.update", "update"),
    ("pbx.extension.delete", "delete"),
    ("pbx.ring_group.create", "create"),
    ("pbx.ring_group.update", "update"),
    ("pbx.ring_group.delete", "delete"),
    ("pbx.inbound_route.create", "create"),
    ("pbx.inbound_route.delete", "delete"),
]


def _service_for(feature: str) -> type:
    for cls, mod in SERVICES:
        if any(f == feature for f, _ in getattr(mod, "_APPLY", {})):
            return cls
    raise AssertionError(f"no service takes {feature}")


def test_each_service_declares_its_table() -> None:
    for cls, mod in SERVICES:
        assert cls.STAGED_WRITES is mod._APPLY
        assert len(mod._APPLY) == (3 if cls.__name__ in WRITABLE else 0), cls.__name__


@pytest.mark.parametrize(("feature", "operation"), UI_PAIRS)
def test_what_the_pbx_page_stages_is_accepted(feature: str, operation: str) -> None:
    cls = _service_for(feature)
    got = cls.__new__(cls).prepare_staged_change(
        feature=feature, operation=operation, payload={"name": "x"}, target_id="100"
    )
    assert got == ({"name": "x"}, "100")


@pytest.mark.parametrize(
    ("cls", "feature", "operation"),
    [
        (cls, f"pbx.{noun}.create", "delete")
        for (cls, _), noun in zip(
            SERVICES,
            ["extension", "inbound_route", "ivr", "queue", "ring_group", "trunk"],
            strict=True,
        )
        if cls.__name__ in WRITABLE
    ],
)
async def test_a_feature_staged_under_another_operation_is_refused_before_the_pbx(
    cls: type, feature: str, operation: str
) -> None:
    svc = cls.__new__(cls)
    looked_up: list[Any] = []

    async def _load_pbx(*args: Any) -> Any:
        looked_up.append(args)
        raise AssertionError("the PBX was looked up for a change that cannot apply")

    svc._load_pbx = _load_pbx
    with pytest.raises(HTTPException) as exc:
        await svc.stage_change(
            feature=feature,
            operation=operation,
            payload={},
            controller_id=uuid4(),
            organization_id=uuid4(),
            target_id="100",
        )
    assert exc.value.status_code == 400
    assert "it takes create" in str(exc.value.detail)
    assert looked_up == []


class _Client:
    """A FreePBX client stand-in: each call is recorded by method name."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        async def _call(*args: Any, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(name)
            return {"ok": True}

        return _call


@pytest.mark.parametrize(("cls", "feature", "operation", "method"), ENTRIES)
async def test_each_table_entry_reaches_its_client_method(
    cls: type, feature: str, operation: str, method: str
) -> None:
    assert callable(getattr(FreePBXAdapter, method, None)), method
    client = _Client()
    svc = cls.__new__(cls)

    async def _controller(*_: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def _client(_: Any) -> Any:
        return client

    svc._get_controller = _controller
    svc._get_client = _client
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature=feature,
        operation=operation,
        target_id="100",
        payload={"extension": "100", "name": "x"},
    )
    await svc.build_applier(change)(change)
    assert client.calls == [method, "disconnect"]
