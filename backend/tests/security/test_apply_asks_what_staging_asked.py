# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E546: applying a staged change never asks for less than staging it did.

A change is staged on its vendor's own route and applied on one shared route, which
looks the right up in two lists (``_required_apply_permission`` and
``_required_apply_role``). A feature left out of those lists falls back to its
vendor's ordinary right, so whoever may not stage the change may still apply one that
someone else staged. ``mikrotik.system.backup.upload`` was such a feature.

The rights are not read from the source here. Every staging route is run for every
feature name the vendor services know, with a caller who passes each check and writes
it down, and what was asked is compared with what the apply route asks.
"""

from __future__ import annotations

import ast
import importlib
import re
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute

from app.api.v1.endpoints.adapter_omada_vpn import (
    _required_apply_permission,
    _required_apply_role,
)
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, ROLE_HIERARCHY
from app.schemas.gateway_vpn import PendingChangeRequest

APP_DIR = Path(__file__).resolve().parents[2] / "app"
_FEATURE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
_PREFIX = re.compile(r"(?:[a-z][a-z0-9_]*\.)+")
# A route may ask for the ordinary network right first and for a higher one after it.
# Applying needs only the higher one: no role holds it without the ordinary right.
_INCLUDES = {
    "controller:write": {"network:write"},
    "firmware:upgrade": {"network:write", "controller:write", "firewall:write"},
}


class _Caller:
    """Passes every check a staging route makes, and keeps what was asked."""

    is_scoped = False
    is_superuser = False
    is_org_admin = False
    is_site_limited = False
    role = "site_admin"

    def __init__(self) -> None:
        self.id = uuid4()
        self.organization_id = uuid4()
        self.user = self
        self.email = "caller@example.invalid"
        self.permissions_asked: set[str] = set()
        self.roles_asked: set[str] = set()

    def has_permission(self, permission: str) -> bool:
        self.permissions_asked.add(permission)
        return True

    def has_all_permissions(self, permissions: list[str]) -> bool:
        self.permissions_asked.update(permissions)
        return True

    def has_min_role(self, role: str) -> bool:
        self.roles_asked.add(role)
        return True


class _NoDatabase:
    """Any use of the database ends the request: the rights are checked before it."""

    def __getattr__(self, name: str) -> Any:
        raise LookupError(name)


def _feature_names() -> list[str]:
    """Every dotted name in the services that stage changes, and in their routes.

    A prefix a route accepts (``proxmox.sdn.``) stands for a name nobody listed yet.
    """
    files = [*(APP_DIR / "services").glob("adapter_*.py")]
    files += (APP_DIR / "services").glob("hypervisor_*.py")
    files += (APP_DIR / "api" / "v1" / "endpoints").glob("adapter_*.py")
    names: set[str] = set()
    for file in files:
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if _FEATURE.fullmatch(node.value):
                    names.add(node.value)
                elif _PREFIX.fullmatch(node.value):
                    names.add(node.value + "not_listed")
    return sorted(names)


def _staging_routes() -> list[APIRoute]:
    # Each module's own router: FastAPI keeps an included router closed, so the combined
    # one lists none of these. What the combined one adds for a destructive feature is the
    # apply route's own role check, so leaving it out hides no difference.
    routers = [
        importlib.import_module(f"app.api.v1.endpoints.{file.stem}").router
        for file in sorted((APP_DIR / "api" / "v1" / "endpoints").glob("adapter_*.py"))
    ]
    return [
        route
        for router in routers
        for route in router.routes
        if isinstance(route, APIRoute)
        and "POST" in route.methods
        and route.path.endswith("/changes/{feature}")
    ]


async def _run_checks(dependant: Any, caller: _Caller, feature: str) -> None:
    """The right checks a request passes before its handler runs."""
    for dependency in dependant.dependencies:
        name = getattr(dependency.call, "__qualname__", "")
        if name.startswith("require_"):
            await dependency.call(current_user=caller)
        elif name == "enforce_catastrophic_stage_role":
            await dependency.call(current_user=caller, feature=feature)


async def _asked_to_stage(route: APIRoute, feature: str) -> _Caller | None:
    """What the route asks for before it stages ``feature``; None when it refuses it."""
    caller = _Caller()
    await _run_checks(route.dependant, caller, feature)
    values: dict[str, Any] = {
        "controller_id": uuid4(),
        "pbx_id": uuid4(),
        "site_id": uuid4(),
        "feature": feature,
        "operation": "create",
        "body": PendingChangeRequest(payload={}),
        "user": caller,
        "session": _NoDatabase(),
    }
    dependant = route.dependant
    wanted = {field.name for field in [*dependant.path_params, *dependant.query_params]}
    wanted |= {field.name for field in dependant.body_params}
    wanted |= {sub.name for sub in dependant.dependencies if sub.name}
    arguments = {name: values[name] for name in wanted}
    try:
        await route.endpoint(**arguments)
    except HTTPException as refused:
        if refused.status_code == 400 and "only accepts" in str(refused.detail):
            return None
    except Exception:  # noqa: BLE001 - the change is not stored here, only its checks run
        pass
    return caller


def _shortfall(feature: str, permissions: set[str], roles: set[str]) -> str | None:
    """What staging asked for and applying does not, in words; None when nothing."""
    permission = _required_apply_permission(feature)
    role = _required_apply_role(feature)
    missing = permissions - {permission} - _INCLUDES.get(permission, set())
    level = ROLE_HIERARCHY[role] if role else 0
    low = {asked for asked in roles if ROLE_HIERARCHY[asked] > level}
    if not missing and not low:
        return None
    return (
        f"{feature}: staging asks {sorted(permissions | roles)}, "
        f"applying asks {[permission, *([role] if role else [])]}"
    )


async def test_every_staging_route_asks_no_more_than_the_apply_route() -> None:
    """E546: whoever may not stage a change may not apply it either, for every vendor."""
    names = _feature_names()
    found: set[str] = set()
    vendors: set[str] = set()
    for route in _staging_routes():
        accepted = 0
        for feature in names:
            asked = await _asked_to_stage(route, feature)
            if asked is None:
                continue
            accepted += 1
            vendors.add(feature.split(".", 1)[0])
            assert asked.permissions_asked, f"{feature}: staging asked for no right at all"
            gap = _shortfall(feature, asked.permissions_asked, asked.roles_asked)
            if gap:
                found.add(gap)
        assert accepted, f"{route.endpoint.__module__}: no feature name known for its route"

    assert sorted(found) == []
    # The run reached every vendor, so an empty list means something.
    assert {"mikrotik", "unifi", "proxmox", "opnsense", "pfsense", "openwrt"} <= vendors
    assert {"pbx", "vpn", "firewall", "system", "bulk", "firmware", "storage"} <= vendors


@pytest.mark.parametrize(
    "module",
    ["firewall", "hypervisor", "network", "storage", "voip"],
)
def test_a_role_that_may_apply_an_automation_write_may_also_start_it(module: str) -> None:
    """E546, the other way in: an automation or assistant action that stages a change.

    These name their right in the module's own words (``hypervisor.manage_vms``), so the
    roles that hold them are compared instead of the names.
    """
    from app.core.dependencies import CurrentUser
    from app.core.fabric.operations import Operation

    source = importlib.import_module(f"app.modules.{module}.module")
    classes = [
        item
        for item in vars(source).values()
        if isinstance(item, type) and item.__module__ == source.__name__
    ]
    operations = [
        operation
        for cls in classes
        if hasattr(cls, "get_operations")
        for operation in cls().get_operations()
        if isinstance(operation, Operation) and operation.write
    ]
    assert operations

    def holds(role: str, permission: str) -> bool:
        caller = CurrentUser.__new__(CurrentUser)
        caller._scoped = True  # only the list counts, not the role's name
        caller.permissions = DEFAULT_ROLE_PERMISSIONS[role]
        return caller.has_permission(permission)

    gaps = [
        f"{role}: {operation.id} ({operation.feature})"
        for operation in operations
        for role in DEFAULT_ROLE_PERMISSIONS
        if role != "super_admin"
        and holds(role, _required_apply_permission(operation.feature or operation.id))
        and not holds(role, operation.permission or "")
    ]
    assert gaps == []
