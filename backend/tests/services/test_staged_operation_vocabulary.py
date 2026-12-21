# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every apply table keys on an operation the staging chokepoint accepts.

``AdapterStagingService.stage_change`` takes create, update and delete only (an
action such as a reboot stages as ``create``). The TrueNAS scrub was routed as
``("storage.scrub", "start")``: the route accepted it, the apply table had it and
the unit tests applied it, but staging refused ``start`` with a 400, so no scrub
could be staged at all. Found on the lab FreeSDN against the lab TrueNAS
(2026-12-07). The scrub now stages as ``create`` and the Storage page's ``start``
is mapped by the route.
"""

from __future__ import annotations

import importlib
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_staging import STAGED_OPERATIONS, AdapterStagingService

SERVICES = Path(__file__).resolve().parents[2] / "app" / "services"


def _apply_tables() -> dict[str, dict[Any, Any]]:
    tables: dict[str, dict[Any, Any]] = {}
    for path in sorted(SERVICES.glob("*.py")):
        if not re.search(r"^_APPLY\b", path.read_text(encoding="utf-8"), re.M):
            continue
        module = importlib.import_module(f"app.services.{path.stem}")
        table = getattr(module, "_APPLY", None)
        if isinstance(table, dict):
            tables[path.stem] = table
    return tables


def test_every_apply_table_keys_on_a_staged_operation() -> None:
    tables = _apply_tables()
    assert len(tables) >= 60, f"only {len(tables)} apply tables found: the scan broke"
    wrong = sorted(
        f"{name}: {key}"
        for name, table in tables.items()
        for key in table
        if isinstance(key, tuple)
        and len(key) == 2
        and isinstance(key[1], str)
        and key[1] not in STAGED_OPERATIONS
    )
    assert not wrong, f"keyed on an operation staging refuses: {wrong}"


def test_the_response_schema_names_the_same_operations() -> None:
    from app.schemas.gateway_vpn import ChangeOperation

    assert get_args(ChangeOperation) == STAGED_OPERATIONS


@pytest.mark.parametrize("operation", ["start", "run", "reboot"])
async def test_the_chokepoint_refuses_anything_else(operation: str) -> None:
    with pytest.raises(HTTPException) as exc:
        await AdapterStagingService(None).stage_change(  # type: ignore[arg-type]
            organization_id=uuid4(),
            controller_id=uuid4(),
            feature="storage.scrub",
            operation=operation,
            payload={"pool": "tank"},
        )
    assert exc.value.status_code == 400


class _Staged(Exception):
    pass


@pytest.mark.parametrize(
    ("feature", "operation"),
    [
        ("storage.scrub", "start"),
        ("truenas.storage.scrub", "start"),
        ("storage.scrub", "create"),
    ],
)
async def test_a_scrub_from_the_storage_page_stages_as_create(
    monkeypatch: pytest.MonkeyPatch, feature: str, operation: str
) -> None:
    from app.api.v1.endpoints import adapter_truenas_storage as route
    from app.schemas.gateway_vpn import PendingChangeRequest

    staged: list[str] = []

    class _Service:
        def __init__(self, _session: Any) -> None:
            pass

        async def stage_change(self, **kwargs: Any) -> Any:
            staged.append(kwargs["operation"])
            raise _Staged

    monkeypatch.setattr(route, "GatewayTrueNASStorageService", _Service)
    user = SimpleNamespace(id=uuid4(), organization_id=uuid4())
    with pytest.raises(_Staged):
        await route.stage_storage_change(
            uuid4(),
            feature,
            operation,
            PendingChangeRequest(payload={"pool": "tank"}),
            user,  # type: ignore[arg-type]
            None,  # type: ignore[arg-type]
        )
    assert staged == ["create"]
    assert staged[0] in STAGED_OPERATIONS


def test_a_scrub_applies_from_create() -> None:
    from app.services.adapter_truenas_storage import _APPLY

    assert _APPLY[("storage.scrub", "create")] == "start_scrub"
    assert ("storage.scrub", "start") not in _APPLY
