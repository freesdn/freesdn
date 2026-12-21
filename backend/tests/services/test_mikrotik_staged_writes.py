# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik change its applier cannot run is refused when it is staged.

Before 27.01 such a change was stored and failed only when applied ("no applier for
feature=... operation=..."). The firmware tab's check, download, install and cancel and
the backup tab's restore were staged as ``update`` while their appliers take ``create``,
and the interfaces tab's bridge writes had no applier at all. Each MikroTik service now
declares its applier table as ``STAGED_WRITES`` and staging checks it.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any

import pytest
from fastapi import HTTPException

import app.services as services_pkg
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService


def _mikrotik_services() -> list[tuple[Any, Any]]:
    found = []
    for info in pkgutil.iter_modules(services_pkg.__path__):
        if not info.name.startswith("adapter_mikrotik_") or info.name.endswith("_preflight"):
            continue
        module = importlib.import_module(f"app.services.{info.name}")
        for value in vars(module).values():
            if (
                isinstance(value, type)
                and issubclass(value, GatewayServiceBase)
                and value is not GatewayServiceBase
                and value.__module__ == module.__name__
            ):
                found.append((module, value))
    return found


SERVICES = _mikrotik_services()


def test_every_mikrotik_service_declares_its_applier_table() -> None:
    assert len(SERVICES) == 13
    for module, cls in SERVICES:
        assert cls.STAGED_WRITES is module._APPLY, cls.__name__


def _prepare(feature: str, operation: str) -> Any:
    svc = GatewayMikrotikSystemService.__new__(GatewayMikrotikSystemService)
    return svc.prepare_staged_change(
        feature=feature, operation=operation, payload={"x": 1}, target_id="t"
    )


@pytest.mark.parametrize(
    "feature",
    [
        "mikrotik.system.firmware.check",
        "mikrotik.system.firmware.download",
        "mikrotik.system.firmware.install",
        "mikrotik.system.firmware.cancel",
        "mikrotik.system.backup.restore",
    ],
)
def test_an_operation_the_applier_lacks_is_refused_when_staged(feature: str) -> None:
    with pytest.raises(HTTPException) as refused:
        _prepare(feature, "update")
    assert refused.value.status_code == 400
    assert "it takes create" in refused.value.detail
    assert "nothing was staged" in refused.value.detail
    assert _prepare(feature, "create") == ({"x": 1}, "t")


def test_a_feature_with_no_applier_is_refused_when_staged() -> None:
    with pytest.raises(HTTPException) as refused:
        _prepare("mikrotik.system.no_such_thing", "create")
    assert refused.value.status_code == 400
    assert "FreeSDN cannot apply it" in refused.value.detail


def test_a_service_without_a_table_stages_as_given() -> None:
    svc = GatewayServiceBase.__new__(GatewayServiceBase)
    assert svc.prepare_staged_change(
        feature="anything", operation="anything", payload={}, target_id=None
    ) == ({}, None)
