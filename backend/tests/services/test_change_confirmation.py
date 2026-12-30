# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E573: the server says which staged changes need the typed confirmation.

The page had a list of its own, and what was missing from it (a Proxmox restore, prune,
rollback or HA rule, an Omada firmware upgrade) was staged and could never be applied. The
reply now says ``requires_confirmation``, from the function the apply path asks as well.
Every pair an applier has an entry for is walked here, so neither the gates nor an
applier's own check can ask for a confirmation the reply does not announce.

A check that asks only once it has read the device cannot be announced before it has
(``test_mikrotik_reach_frees_the_change``). So every refusal that asks for the confirmation
is answered with one coded reply, and leaves the change pending: the page asks the operator
and sends the same request again.
"""

import ast
import importlib
import pkgutil
from pathlib import Path
from types import SimpleNamespace
from typing import get_args
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from sqlalchemy import update

import app.services as services_pkg
from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterConfirmationRequiredError
from app.api.v1.endpoints import adapter_omada_vpn
from app.core import controller_reach, device_slot
from app.core.dependencies import get_current_user
from app.core.middleware import setup_exception_handlers
from app.db.session import get_session
from app.models.core import Controller
from app.models.staging import AdapterPendingChange
from app.schemas.gateway_vpn import PendingChangeResponse
from app.services import adapter_proxmox_backup as proxmox_backup
from app.services import adapter_proxmox_payload, adapter_staging
from app.services import hypervisor_cluster_operations as cluster_operations
from app.services.adapter_mikrotik_reach import asked_with_its_reason
from app.services.adapter_staging import AdapterStagingService
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows
from tests.services.test_staged_operation_vocabulary import _apply_tables
from tests.services.test_staged_writes_ratchet import SERVICES

PAYLOAD = {
    "node": "pve1",
    "vmid": 101,
    "vm_type": "qemu",
    "snapname": "before-upgrade",
    "storage": "local",
    "action": "restart",
    "password": "synthetic",  # a new user of a router needs one
}
PAIRS = sorted((name, *pair) for name, table in _apply_tables().items() for pair in table)
SERVICE_ACTION = ("proxmox.node.service_action", "create")


def _answer(feature, operation, payload=None, target_id="corosync"):
    from app.services.adapter_preflight_common import change_requires_confirmation

    return change_requires_confirmation(feature, operation, payload or PAYLOAD, target_id)


class _Through(Exception):
    """No gate stopped the change."""


async def test_the_answer_is_what_the_apply_gate_does(power, monkeypatch):
    """Every registered pair, applied without the confirmation."""
    assert len(PAIRS) > 400

    async def _after_the_gates(_db, change):
        # E1571: the question about these waits for what the router's rows say.
        if not asked_with_its_reason(change):
            raise _Through

    # The first thing after the gates; nothing is claimed or sent.
    monkeypatch.setattr(cluster_operations, "guard_cluster_conflicts", _after_the_gates)
    # Here they say nothing, and the question has to come all the same.
    monkeypatch.setattr(AdapterStagingService, "_ask_before_cutting_off", AsyncMock())
    turn = AsyncMock(return_value=AsyncMock())
    monkeypatch.setattr(device_slot, "acquire_write_turn", turn)
    monkeypatch.setattr(controller_reach, "hold_for_write", AsyncMock(side_effect=_Through))
    # One payload for every pair: which keys a Proxmox change takes is not asked here.
    monkeypatch.setattr(adapter_proxmox_payload, "refuse_unknown_keys", MagicMock())
    cases = [(name, feature, operation, "corosync") for name, feature, operation in PAIRS]
    cases.append(("adapter_proxmox_node", *SERVICE_ACTION, "pveproxy"))
    wrong = []
    async with power.sessions() as db:
        row = AdapterPendingChange(
            id=uuid4(),
            organization_id=power.org,
            site_id=power.site,
            controller_id=power.controller,
            feature="x",
            operation="create",
            payload=PAYLOAD,
            status="pending",
        )
        db.add(row)
        await db.commit()
        for name, feature, operation, target in cases:
            vendor = name.split("_")[1]
            await db.execute(
                update(Controller)
                .where(Controller.id == power.controller)
                .values(controller_type=vendor)
            )
            row.feature, row.operation, row.target_id = feature, operation, target
            await db.commit()
            try:
                await AdapterStagingService(db).apply_change(
                    row.id, force=True, confirmed=False, applier=AsyncMock()
                )
            except _Through:
                refused = False
            except HTTPException as exc:
                assert exc.status_code == 409 and "confirmed=true" in exc.detail, (feature, exc)
                assert type(exc).__name__ == "ConfirmationRequiredError", feature
                refused = True
            await db.rollback()
            if refused is not _answer(feature, operation, target_id=target):
                wrong.append((feature, operation, target, refused))
    assert not wrong
    assert (await rows(power))[0].status == "pending"


def _plan(module):
    """A plan that passes, so that the check behind it is reached. An older firewall
    intent never has one: it is refused with a 400 whatever is confirmed."""
    own = getattr(module, "FEATURE", None)

    def plan(change):
        if own and change.feature != own:
            raise HTTPException(400, detail="not a reviewed operation")
        return dict(change.payload)

    return plan


def _asks(exc):
    if isinstance(exc, AdapterConfirmationRequiredError):
        return True
    return (
        isinstance(exc, HTTPException) and exc.status_code == 409 and "confirm" in str(exc.detail)
    )


async def test_no_proxmox_applier_asks_for_more(monkeypatch):
    """A Proxmox applier checks again, and some of those checks were known to no gate."""
    for info in pkgutil.iter_modules(services_pkg.__path__):
        if info.name.startswith("hypervisor_"):
            module = importlib.import_module(f"app.services.{info.name}")
            if hasattr(module, "validated_plan"):
                monkeypatch.setattr(module, "validated_plan", _plan(module))
    adapter = MagicMock()
    for method in ("get_cluster_resources", "get_storage_content", "disconnect"):
        setattr(adapter, method, AsyncMock(return_value=AdapterResult.ok([])))
    asked = set()
    for name, feature, operation in PAIRS:
        if not name.startswith("adapter_proxmox_"):
            continue
        for extra in ({}, {"guest_change_version": 1, "action": "template"}):
            service = SERVICES[name.removeprefix("adapter_")][1](MagicMock())
            service._get_controller = AsyncMock()
            service._get_proxmox_adapter = AsyncMock(return_value=adapter)
            change = SimpleNamespace(
                feature=feature,
                operation=operation,
                target_id="corosync",
                payload={**PAYLOAD, **extra, "confirmed": False},
                controller_id=uuid4(),
                organization_id=uuid4(),
                site_id=uuid4(),
            )
            try:
                await service.build_applier(change)(change)
            except Exception as exc:
                if _asks(exc):
                    asked.add((feature, operation))
    # The walk reached the checks: these four were asked for by the applier alone.
    assert asked >= {
        ("proxmox.backup.job", "create"),
        ("proxmox.cluster.task_stop", "create"),
        ("proxmox.firewall.operation", "create"),
        ("proxmox.storage.upload", "create"),
        SERVICE_ACTION,
    }
    assert not [pair for pair in sorted(asked) if not _answer(*pair)]


@pytest.mark.parametrize(
    "feature,payload,target,expected",
    [
        ("proxmox.backup.restore", {}, None, True),
        ("proxmox.backup.prune", {}, None, True),
        ("proxmox.snapshot.rollback", {}, "s1", True),
        ("proxmox.vm.convert_to_template", {}, "101", True),
        ("proxmox.vm.guest_agent_exec", {}, "101", True),
        ("proxmox.vm.guest_agent_file_write", {}, "101", True),
        ("proxmox.vm.remote_migrate", {}, "101", True),
        ("proxmox.container.remote_migrate", {}, "101", True),
        ("proxmox.ha.rule", {}, "primary", True),
        ("proxmox.node.service_action", {"action": "restart"}, "corosync", True),
        ("proxmox.node.service_action", {"action": "start"}, "corosync", False),
        ("proxmox.node.service_action", {"action": "restart"}, "pveproxy", False),
        ("proxmox.vm.start", {}, "101", False),
        ("opnsense.system.backup_delete", {}, None, True),
        ("mikrotik.system.tool_fetch", {}, None, True),
        ("mikrotik.system.export_config", {}, None, False),
        ("firmware.upgrade", {}, None, True),
        ("firmware.upgrade.batch", {}, None, True),
        ("system.backup.restore", {}, None, True),
        ("system.backup", {}, None, False),
        # E1390: it erases every disk of the pool.
        ("storage.pool", {}, None, True),
        ("truenas.storage.pool", {}, None, True),
        ("storage.dataset", {}, None, False),
    ],
)
async def test_the_reply_says_it(power, feature, payload, target, expected):
    change = AdapterPendingChange(
        id=uuid4(),
        organization_id=power.org,
        site_id=power.site,
        controller_id=power.controller,
        feature=feature,
        operation="create",
        target_id=target,
        payload=payload,
        status="pending",
    )
    async with power.sessions() as db:
        db.add(change)
        await db.commit()
        await db.refresh(change)
        reply = PendingChangeResponse.from_model(change)
    assert reply.model_dump()["requires_confirmation"] is expected


@pytest.fixture
async def page(power):
    """The pending changes' own routes, as the page calls them."""
    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(adapter_omada_vpn.router)

    async def session():
        async with power.sessions() as db:
            yield db

    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_current_user] = lambda: power.user
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def _staged_prune(power, monkeypatch):
    adapter = MagicMock()
    adapter.prune_backups = AsyncMock(return_value=AdapterResult.ok(None))
    adapter.disconnect = AsyncMock()
    monkeypatch.setattr(
        proxmox_backup.GatewayProxmoxBackupService,
        "_get_proxmox_adapter",
        AsyncMock(return_value=adapter),
    )
    async with power.sessions() as db:
        staged = await AdapterStagingService(db).stage_change(
            organization_id=power.org,
            site_id=power.site,
            controller_id=power.controller,
            feature="proxmox.backup.prune",
            operation="create",
            payload={"node": "pve1", "storage": "local", "vmid": 101, "keep_last": 3},
            actor_id=power.user.id,
        )
        await db.commit()
        return adapter, f"/gateway-vpn/changes/{staged.id}/apply"


async def test_a_prune_staged_on_the_page_can_be_applied(power, page, monkeypatch):
    """What the page does: the reply decides whether the apply carries the confirmation."""
    adapter, apply = await _staged_prune(power, monkeypatch)
    listed = await page.get(
        f"/gateway-vpn/changes/by-gateway/{power.controller}", params={"vendor": "proxmox"}
    )
    (change,) = listed.json()
    body = {"force": True, "confirmed": change["requires_confirmation"]}
    reply = await page.post(apply, json=body)
    assert (reply.status_code, reply.json()["status"]) == (200, "applied"), reply.text
    adapter.prune_backups.assert_awaited_once()


async def test_the_question_has_a_code_and_leaves_the_change_pending(power, page, monkeypatch):
    """What the page goes by when the change's reply did not say it: ``error.type``."""
    adapter, apply = await _staged_prune(power, monkeypatch)
    refused = await page.post(apply, json={"force": True})
    assert refused.status_code == 409
    error = refused.json()["error"]
    assert "confirmed=true" in error.pop("message")
    # E1001: and it names the parameter that answers, which the page went by the text for.
    assert error == {
        "code": 409,
        "type": "confirmation_required",
        "confirm_with": "confirmed",
        "request_id": None,
    }

    # Not a failure: nothing was sent, no failure is recorded or told to anyone.
    adapter.prune_backups.assert_not_awaited()
    row = (await rows(power))[0]
    assert (row.status, row.failure_reason) == ("pending", None)
    told = adapter_staging._publish_change_event.await_args_list
    assert "controller.change.failed" not in [call.kwargs.get("event_type") for call in told]

    again = await page.post(apply, json={"force": True, error["confirm_with"]: True})
    assert (again.status_code, again.json()["status"]) == (200, "applied"), again.text


def _questions():
    """Every raise in the app whose text asks for ``confirmed=true``: (file, line, how)."""
    app = Path(services_pkg.__file__).parents[1]
    for path in sorted(app.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)):
                continue
            text = "".join(
                part.value
                for part in ast.walk(node.exc)
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
            )
            if "confirmed=true" in text or "explicit confirmation" in text:
                how = getattr(node.exc.func, "id", getattr(node.exc.func, "attr", ""))
                yield path.relative_to(app).as_posix(), node.lineno, how


def test_every_question_is_asked_the_same_way():
    """A bare 409 reads like any other conflict: the page shows it and cannot go on."""
    asked = list(_questions())
    assert len(asked) > 30
    coded = {"confirmation_required", "AdapterConfirmationRequiredError"}
    # Refuses the direct path whatever is confirmed, and names the staged one.
    other = {"modules/hypervisor/service.py": "ValueError"}
    assert not [q for q in asked if q[2] not in coded and other.get(q[0]) != q[2]]


#: Questions that no parameter of the request answers, so none is named: (file, function).
NO_PARAMETER = {
    # The answer is ``confirmed`` inside the task's own data.
    ("api/v1/endpoints/agents.py", "create_task"),
    # Only the staging applier's ``force`` passes these; no request reaches them.
    ("adapters/proxmox/adapter.py", "delete_storage_volume"),
    ("adapters/proxmox/adapter.py", "delete_custom_certificate"),
}
#: Questions of two routes, each of which says which parameter answers it: the gateway's
#: page takes ``confirm_cut_off``, a staged change ``confirmed``. (file, function)
NAMED_BY_THE_CALLER = {("services/adapter_opnsense_firewall.py", "refuse_while_rules_wait")}


def _asking():
    """Every place in the app that makes the question: (file, function, line, parameter)."""
    makers = {
        "confirmation_required",
        "ConfirmationRequiredError",
        "AdapterConfirmationRequiredError",
    }
    app = Path(services_pkg.__file__).parents[1]

    def walk(node, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Call):
            made = getattr(node.func, "id", getattr(node.func, "attr", ""))
            if made in makers and function != "confirmation_required":
                given = [k.value for k in node.keywords if k.arg == "confirm_with"]
                yield function, node.lineno, ast.unparse(given[0]) if given else None
        for child in ast.iter_child_nodes(node):
            yield from walk(child, function)

    for path in sorted(app.rglob("*.py")):
        file = path.relative_to(app).as_posix()
        for found in walk(ast.parse(path.read_text(encoding="utf-8")), ""):
            yield file, *found


def test_every_question_names_the_parameter_that_answers_it():
    """E1001: the page read the parameter out of the text. A route can take two of them
    (``confirmed`` and ``confirm_cut_off``), and another wording sent the wrong one.

    A new question names its parameter: ``confirmation_required(text, confirm_with=...)``.
    """
    from app.adapters.exceptions import ConfirmWith

    asking = list(_asking())
    assert len(asking) > 50
    known = {repr(name) for name in get_args(ConfirmWith)}
    passed_on = {q[:2] for q in asking if q[3] == "confirm_with"}
    assert passed_on == NAMED_BY_THE_CALLER
    assert not [q for q in asking if q[3] not in {None, "confirm_with"} | known]

    unnamed = [q for q in asking if q[3] is None and q[:2] not in NO_PARAMETER]
    assert not unnamed, f"name the parameter that answers with confirm_with=: {unnamed}"
    assert {q[:2] for q in asking if q[3] is None} >= NO_PARAMETER


def test_the_coded_reply_is_built_in_one_place():
    """E1001: a reply of this type made by hand would leave the parameter out."""
    app = Path(services_pkg.__file__).parents[1]
    by_hand = [
        path.relative_to(app).as_posix()
        for path in sorted(app.rglob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Dict)
        for key, value in zip(node.keys, node.values, strict=True)
        if isinstance(key, ast.Constant)
        and key.value == "type"
        and isinstance(value, ast.Constant)
        and value.value == "confirmation_required"
    ]
    assert by_hand == ["core/middleware.py"]
