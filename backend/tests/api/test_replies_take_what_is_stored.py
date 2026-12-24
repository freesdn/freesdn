# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1081: a reply shows what is stored or what a device said, whatever that is.

Many replies inherited the limits of the request that writes the same thing. One site with a
slug of capitals, one device with a MAC address of twelve digits, one port with VLAN 4095, and
the whole list was a server error. The limits belong to what somebody types.
"""

from __future__ import annotations

import dis
import json
import subprocess
import sys
import types
import typing
from pathlib import Path
from typing import Any

import annotated_types
import pytest
from pydantic import BaseModel
from pydantic.fields import FieldInfo

BACKEND = Path(__file__).resolve().parents[2]

#: Replies that may have limits, each with the reason. A name with a dot at its end is a
#: module.
ALLOWED = {
    # Signed or hashed documents: one that does not fit must not be sent as if it did.
    "app.schemas.agent_release_operation_contract.": "the contract of a release operation",
    "app.schemas.agents.AgentRegisterResponse": "the digest of our own key",
    # Answers 409 and says what to repair (services/agent_release_catalogue.py).
    "app.schemas.agent_release_catalogue.": "a row that does not fit has an answer of its own",
    # What the same request named, checked when it came in.
    "app.modules.hypervisor.firewall_schemas.FirewallTarget": "the request's own target",
    "app.modules.hypervisor.schemas.TaskStopSnapshot": "the request's own target",
    "app.modules.hypervisor.schemas.TaskStopResponse": "the request's own target",
    "app.modules.hypervisor.dashboard_schemas.DashboardMetricCoverage": "counts made here",
}
#: Types that refuse some texts.
_PICKY = {"EmailStr", "NameEmail", "IPvAnyAddress", "IPvAnyInterface", "IPvAnyNetwork"}
_PICKY |= {"IPv4Address", "IPv6Address", "IPv4Network", "IPv6Network", "AnyUrl", "HttpUrl"}


def _reply_models() -> dict[type[BaseModel], str]:
    """Every model a route of the app replies with, the nested ones too, and one route."""
    import asyncio

    from app.core.config import settings
    from app.main import app
    from app.modules.loader import ModuleLoader

    async def mount_the_modules() -> None:
        loader = ModuleLoader()
        loader.discover_modules()
        await loader.load_all_modules()
        loader.register_routes(app, prefix=settings.API_V1_PREFIX)

    asyncio.run(mount_the_modules())
    found: dict[type[BaseModel], str] = {}

    def look_at(kind: Any, route: str) -> None:
        if isinstance(kind, typing.TypeAliasType):
            kind = kind.__value__
        if isinstance(kind, type) and issubclass(kind, BaseModel) and kind not in found:
            found[kind] = route
            for field in kind.model_fields.values():
                look_at(field.annotation, route)
        for part in typing.get_args(kind):
            look_at(part, route)

    def walk(routes: Any) -> None:
        for route in routes:
            # FastAPI keeps an included router as one entry (test_no_route_is_shadowed.py).
            if inner := getattr(route, "original_router", None):
                walk(inner.routes)
            elif (model := getattr(route, "response_model", None)) is not None:
                look_at(model, route.path)

    walk(app.router.routes)
    return found


def _limits(kind: Any) -> list[str]:
    """The limits in a field or a type, those in a list or a union too."""
    metadata: list[Any] = []
    if isinstance(kind, FieldInfo):
        metadata, kind = list(kind.metadata), kind.annotation
    if isinstance(kind, typing.TypeAliasType):
        kind = kind.__value__
    if typing.get_origin(kind) is typing.Annotated:
        metadata += kind.__metadata__
    limits = [
        repr(limit)
        for limit in metadata
        if isinstance(limit, annotated_types.BaseMetadata | annotated_types.GroupedMetadata)
        or getattr(limit, "pattern", None) is not None
    ]
    if getattr(kind, "__name__", "") in _PICKY:
        limits.append(kind.__name__)
    return limits + [limit for part in typing.get_args(kind) for limit in _limits(part)]


def _refuses(function: Any, depth: int = 2) -> bool:
    """Whether a validator raises, itself or in a function of the same module it calls.

    One that hides a secret or reads an old value does not; one that checks an input does.
    """
    function = getattr(function, "__func__", function)
    code = getattr(function, "__code__", None)
    if code is None:
        return False
    if any(step.opname == "RAISE_VARARGS" for step in dis.get_instructions(code)):
        return True
    called = (function.__globals__.get(name) for name in code.co_names)
    return depth > 0 and any(
        _refuses(one, depth - 1)
        for one in called
        if isinstance(one, types.FunctionType) and one.__module__ == function.__module__
    )


def replies_with_limits() -> dict[str, Any]:
    models, found = _reply_models(), {}
    for model, route in models.items():
        name = f"{model.__module__}.{model.__name__}"
        limits = {field: _limits(info) for field, info in model.model_fields.items()}
        checks = model.__pydantic_decorators__
        for validator in (*checks.field_validators.values(), *checks.model_validators.values()):
            if _refuses(validator.func):
                limits[f"validator {validator.cls_var_name}"] = ["raises"]
        if limits := {field: what for field, what in limits.items() if what}:
            found[name] = {"route": route, "limits": limits}
    return {"models": len(models), "found": found}


@pytest.fixture(scope="module")
def replies() -> dict[str, Any]:
    """Collected in a process of its own: loading the modules changes global state."""
    script = (
        "import json, sys; sys.path.insert(0, '.')\n"
        "from tests.api.test_replies_take_what_is_stored import replies_with_limits\n"
        "print('@@@' + json.dumps(replies_with_limits()))"
    )
    done = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", script], capture_output=True, text=True, cwd=BACKEND
    )
    lines = [line for line in done.stdout.splitlines() if line.startswith("@@@")]
    assert lines, done.stderr[-1500:]
    return dict(json.loads(lines[0][3:]))


def _allowed(name: str) -> str | None:
    return next((a for a in ALLOWED if name == a or a.endswith(".") and name.startswith(a)), None)


def test_no_reply_has_the_limits_of_an_input(replies: dict[str, Any]) -> None:
    """E1081: give the reply a class of its own without them, or let the request's class
    inherit from the reply's and add them. An exception needs a reason in ``ALLOWED``."""
    assert replies["models"] > 600, "the walk no longer finds the replies"
    wrong = {name: what for name, what in replies["found"].items() if not _allowed(name)}
    assert not wrong, json.dumps(wrong, indent=1)


def test_every_exception_is_still_one(replies: dict[str, Any]) -> None:
    used = {_allowed(name) for name in replies["found"]}
    assert set(ALLOWED) - used == set()
