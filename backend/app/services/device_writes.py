# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Device writes made directly from a request
====================================================

Two kinds of device write do not wait in the pending-change queue, and each
leaves a record (``docs/agents/STAGING-MIGRATION.md``, options 2 and 3):

* **Configuration writes** (:func:`write_through_staging`). Staged and applied
  in the same request through ``AdapterStagingService.apply_now``: refused
  while read-only mode is on, refused without ``force``, and recorded in the
  staging ledger with who, what, when and the result. The response is the
  adapter's, unchanged.
* **Operational actions** (:func:`audited_device_action`): reboot, PoE cycle,
  PTZ moves and patrols, call control, service restarts and the like. Staging
  models "intent now, effect after review", which fits an action badly: an
  operator rebooting an access point expects it to reboot. These are not
  staged. Each writes an audit record once the device accepts it: user,
  target, action, parameters (secrets removed) and result. Whether an action
  runs in read-only mode is decided by the adapter's own gate, as before.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import AbstractAsyncContextManager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import (
    NOT_SENT,
    OUTCOME_UNKNOWN,
    UNSETTLED_RESULT_CODES,
    AdapterPartsResult,
    AdapterResult,
)
from app.adapters.exceptions import AdapterOutcomeUnknownError, AdapterReadOnlyError
from app.adapters.io_policy import start_time_limit
from app.core.adapter_result import adapter_result_field
from app.core.redaction import redact_secrets
from app.core.transaction_keepalive import kept_with

logger = logging.getLogger(__name__)

#: What an audit record keeps of an action's result: enough for a batch of a hundred
#: devices, with what became of each. A restart of twenty lost the last ones.
_RESULT_CAP = 20_000

#: What a page's request has for its device work: with a last logout it ends inside 55
#: seconds, and nginx gives a page 60.
PAGE_WRITE_SECONDS = 50.0
#: A switch whose turn comes later than this before the end is not begun.
SWITCH_TURN_SECONDS = 12.0

#: The automation run and action (its index) a device write is made for, set by the
#: run driver around each action. The staging ledger row and the audit record carry
#: it, so recovery reads the device's answer from them before it calls the action of
#: a stopped run unknown (G03-7).
automation_action: ContextVar[tuple[UUID, int] | None] = ContextVar(
    "automation_action", default=None
)


def automation_ledger_note(run_id: UUID, index: int) -> str:
    """The staging ledger note of a write made for action ``index`` of a run."""
    return f"made by automation run {run_id}, action {index + 1} (force=true)"


def automation_audit_tag(run_id: UUID, index: int) -> str:
    """The audit tag of an operational action made for action ``index`` of a run."""
    return f"automation-run:{run_id}:{index}"


#: Opens the session a ledger row or audit record is written in, given the
#: caller's session. Tests replace it (see tests/conftest.py): a test's data
#: lives in an uncommitted outer transaction that no other connection can see.
LedgerSessionFactory = Callable[[AsyncSession | None], AbstractAsyncContextManager[AsyncSession]]
ledger_session_factory: LedgerSessionFactory | None = None


@contextlib.asynccontextmanager
async def ledger_session(db: AsyncSession | None) -> AsyncIterator[AsyncSession]:
    """A session of its own for the ledger and the audit record.

    The staging chokepoint commits: the ``applying`` row before the device is
    contacted, the result after. On the caller's session those commits would
    also commit whatever the request had changed so far, before the device
    accepted the write, and a refused write would leave that local change in
    place where it used to be rolled back. So the record is written in its own
    transaction, and the request keeps its own. NullPool, so it is safe from
    any event loop (API workers and Celery alike).
    """
    factory = ledger_session_factory
    if factory is not None:
        async with factory(db) as session:
            yield session
        return
    from app.db.session import celery_session_factory

    async with celery_session_factory() as session:
        yield session


def yes_answers(**asked: bool | None) -> dict[str, bool]:
    """What a person confirmed for a change, for its record: only what was said yes to, by
    the name of the request's flag. That a change known to be able to cut FreeSDN off was
    confirmed was in no record (E728)."""
    return {name: True for name, yes in asked.items() if yes}


async def write_through_staging[T](
    db: AsyncSession,
    *,
    organization_id: UUID,
    controller_id: UUID | None,
    feature: str,
    operation: str,
    payload: dict[str, Any],
    perform: Callable[[], Awaitable[T]],
    force: bool,
    actor_id: UUID | None,
    site_id: UUID | None = None,
    target_id: str | None = None,
    notes: str | None = None,
    return_failed_result: bool = False,
    slot_key: str | None = None,
    answers: dict[str, bool] | None = None,
) -> T:
    """Make a configuration write through the staging chokepoint, in this request.

    ``feature`` is recorded as ``direct.<feature>``; ``operation`` is
    ``create``, ``update`` or ``delete``; ``payload`` describes the write and is
    stored with secrets redacted. ``slot_key`` names the device for a write
    with no controller row (the write waits for that device's turn). ``answers``
    is what a person confirmed for it (``yes_answers``). See
    ``AdapterStagingService.apply_now``.
    """
    from app.services.adapter_staging import AdapterStagingService

    made_for = automation_action.get()
    if notes is None and made_for is not None:
        notes = automation_ledger_note(*made_for)
    async with ledger_session(db) as ledger:
        with kept_with(db):
            return await AdapterStagingService(ledger).apply_now(
                organization_id=organization_id,
                controller_id=controller_id,
                feature=feature,
                operation=operation,
                payload=payload,
                perform=perform,
                force=force,
                actor_id=actor_id,
                site_id=site_id,
                target_id=target_id,
                notes=notes,
                return_failed_result=return_failed_result,
                slot_key=slot_key,
                answers=answers,
            )


def request_actor_id() -> UUID | None:
    """The user making the current request, for code that is not handed one."""
    from app.core.site_access import current_user_var

    actor = getattr(current_user_var.get(), "id", None)
    return actor if isinstance(actor, UUID) else None


async def apply_group_through_staging(
    db: AsyncSession,
    members: list[Any],
    *,
    force: bool,
    actor_id: UUID | None,
    notes: str | None = None,
    operation_key: str | None = None,
) -> Any:
    """A change to several devices, as one staged change group, in this request.

    See ``AdapterStagingService.apply_group_now``: a row per device under one
    group, every member preflighted before any is applied, and an outcome per
    device. Written in its own transaction, like :func:`write_through_staging`.
    """
    from app.services.adapter_staging import AdapterStagingService

    async with ledger_session(db) as ledger:
        with kept_with(db):
            return await AdapterStagingService(ledger).apply_group_now(
                members, force=force, actor_id=actor_id, notes=notes, operation_key=operation_key
            )


async def controller_scope(db: AsyncSession, controller_id: UUID) -> tuple[UUID, UUID | None]:
    """(organization, site) a controller belongs to, for its ledger rows.

    Callers have already authorized the controller; this only reads where it
    lives, so a super administrator's write is recorded under the controller's
    own organization rather than the caller's.
    """
    from fastapi import HTTPException
    from sqlalchemy import select

    from app.models.core import Controller, Site

    # freesdn:include-deleted -- the caller has already authorized this
    # controller; this only reads which organization its ledger row belongs to,
    # which is the same whether or not the site was soft-deleted since.
    row = (
        await db.execute(
            select(Site.organization_id, Controller.site_id)
            .join(Site, Controller.site_id == Site.id)
            .where(Controller.id == controller_id)
        )
    ).first()
    if row is None:
        raise HTTPException(404, detail="controller not found")
    return row[0], row[1]


@dataclass(frozen=True)
class WriteScope:
    """Where a device write is recorded: organization, site and controller."""

    organization_id: UUID
    site_id: UUID | None
    controller_id: UUID | None


async def device_scope(db: AsyncSession, device: Any) -> WriteScope:
    """The scope of a ``devices.devices`` row, read from its site."""
    from fastapi import HTTPException
    from sqlalchemy import select

    from app.models.core import Site

    # freesdn:include-deleted -- as in controller_scope: the device is already
    # authorized; only its organization, for the ledger row, is read here.
    site_id = getattr(device, "site_id", None)
    organization_id = None
    if site_id is not None:
        organization_id = (
            await db.execute(select(Site.organization_id).where(Site.id == site_id))
        ).scalar_one_or_none()
    if organization_id is None:
        raise HTTPException(404, detail="device not found")
    return WriteScope(organization_id, site_id, getattr(device, "controller_id", None))


async def device_slot_key_for(db: AsyncSession, device: Any, scope: WriteScope) -> str:
    """The device slot a write to a ``devices.devices`` row waits on.

    The controller's when the device is reached through one (its writes and
    polls go there), else the device's own address.
    """
    from app.core.device_slot import host_slot_key
    from app.services.adapter_staging import controller_slot_key_for

    key = await controller_slot_key_for(db, scope.controller_id)
    if key is not None:
        return key
    return host_slot_key(
        getattr(device, "ip_address", None), fallback=f"device:{getattr(device, 'id', '')}"
    )


def adapter_kind(adapter: Any) -> type[Any]:
    """The class of an adapter, or of the one a session not taken yet stands for
    (``unifi_deps.UniFiSessionAtTurn``). A class is its own."""
    if isinstance(adapter, type):
        return adapter
    kind: type[Any] = getattr(type(adapter), "adapter_class", type(adapter))
    return kind


def adapter_implements(adapter: Any, name: str) -> bool:
    """True when the adapter, or an adapter class, really implements ``name``.

    ``BaseAdapter`` defines most write methods as a placeholder answering
    NOT_SUPPORTED, so ``hasattr`` is always true; compare against it instead.
    """
    from app.adapters.base import BaseAdapter

    kind = adapter_kind(adapter)
    method = getattr(kind, name, None)
    return method is not None and method is not getattr(BaseAdapter, name, None)


def those_that_take(controllers: Iterable[Any], name: str) -> list[Any]:
    """The controllers whose vendor has ``name`` at all. A site often has more than its
    network controller: a Proxmox host takes no VLAN, a firewall no Wi-Fi (E1519)."""
    from app.services.adapter_factory import AdapterNotFoundError, get_adapter_class

    found = []
    for controller in controllers:
        with contextlib.suppress(AdapterNotFoundError):  # such a type takes nothing
            if adapter_implements(get_adapter_class(str(controller.controller_type)), name):
                found.append(controller)
    return found


def adapter_has(adapter: Any, name: str) -> bool:
    """Whether to call ``name`` on ``adapter`` at all, for a step not every vendor has.

    ``getattr(adapter, "apply_...", None)`` is never None on a ``BaseAdapter``: a missing
    ``get_*``, ``apply_*``, ``create_*``... is a stub that answers NOT_SUPPORTED, which
    reads as a step that failed (E682). Anything else that stands in for an adapter
    (reads made ahead, a test's double) raises for what it does not have.
    """
    from app.adapters.base import BaseAdapter

    if issubclass(adapter_kind(adapter), BaseAdapter) and name not in vars(adapter):
        return adapter_implements(adapter, name)
    return callable(getattr(adapter, name, None))


def refuse_without_port_writes(adapter: Any, what: str, method: str = "change_switch_port") -> None:
    """501 when the vendor's adapter has no ``method``, a write to a switch port.

    Asked before anything else is looked up: a UniFi switch was told to run a sync first
    for a VLAN it could not be given either way.
    """
    if not adapter_implements(adapter, method):
        raise HTTPException(
            501,
            detail=(
                f"FreeSDN cannot write {what} to this controller's switches. "
                "Nothing was sent. Make the change on the controller."
            ),
        )


#: Answers of an adapter that refused a write before it sent anything.
_NOTHING_SENT = frozenset(
    {
        "CONFLICT",
        "INVALID_CONFIG",
        "NOT_SUPPORTED",
        "NOT_IMPLEMENTED",
        "NO_SITE",
        "READ_ONLY",
        NOT_SENT,
    }
)


def mark_port_uncertain(port: Any, failure: Any) -> None:
    """Say in a port's record that the switch may have something else, after a write that
    failed. The next sync reads the port and writes the record anew, without this.

    ``failure`` is the adapter's result or the exception. A write that was refused before
    anything went out changed nothing; of any other one a part can be on the switch.
    """
    refused = isinstance(failure, (HTTPException, AdapterReadOnlyError))
    if port is None or refused or getattr(failure, "error_code", None) in _NOTHING_SENT:
        return
    port.port_metadata = {**(port.port_metadata or {}), "uncertain": True}


class FullConfigPushUnsupported(RuntimeError):
    """The device's adapter cannot apply a whole configuration.

    ``push_full_config`` is a BaseAdapter placeholder that no adapter
    implements yet, so config rollback, drift auto-remediation and bulk config
    push cannot reach any device. Raised before anything is staged or the
    device is contacted; the message is meant for the operator.
    """


# Owner decision for 27.01 (2026-12-10, option a): the enterprise config templates,
# drift (reconciliation) and bulk config push are records only. Their drift compares a
# template with what FreeSDN recorded, not the device; a push or a remediation needs a
# whole-config push no adapter has. The multi-firewall path that reaches real gear is the
# gateway module's, so their refusals send the operator there.
RECORDS_ONLY = (
    "Config templates, drift and bulk config push are records in FreeSDN only and never "
    "touch a device. A change across firewalls goes through Firewall > Orchestration "
    "(VLANs and VLAN templates, distribution with rollback, drift check)."
)


# How a refusal names an adapter whose class name is not the product's own spelling.
_PRODUCT_NAMES = {
    "OpenWRT": "OpenWrt",
    "PfSense": "pfSense",
    "UniFiProtect": "UniFi Protect",
}


def full_config_push_refusal(adapter: Any, what: str, *, records_only: bool = False) -> str | None:
    """Why ``what`` cannot be applied through ``adapter``, or None when it can.

    ``records_only``: ``what`` belongs to the enterprise templates, drift and bulk
    config push, and the refusal says so and points to the gateway pages."""
    if adapter_implements(adapter, "push_full_config"):
        return None
    product = adapter_kind(adapter).__name__.removesuffix("Adapter")
    vendor = _PRODUCT_NAMES.get(product, product) or "device"
    head = (
        f"{what} is not available for this device: FreeSDN's {vendor} adapter "
        "cannot apply a full configuration. Nothing was sent."
    )
    if records_only:
        return f"{head} {RECORDS_ONLY}"
    return f"{head} Make the change on the device or its controller."


async def within[T](adapter: Any, call: Callable[[], Awaitable[T]]) -> T:
    """Run ``call`` inside the adapter's connection context."""
    async with adapter:
        return await call()


def _target(device: Any) -> str:
    return str(getattr(device, "mac_address", None) or getattr(device, "id", ""))


async def write_device_config[T](
    db: AsyncSession,
    device: Any,
    *,
    actor_id: UUID | None,
    feature: str,
    operation: str,
    payload: dict[str, Any],
    perform: Callable[[], Awaitable[T]],
    force: bool = True,
    return_failed_result: bool = True,
    slot_key: str | None = None,
    answers: dict[str, bool] | None = None,
) -> T:
    """:func:`write_through_staging` for a write to one device row.

    ``force`` defaults to True for the routes that have never taken a force
    flag: their behaviour does not change, and the write is now refused in
    read-only mode by the chokepoint itself and recorded. A route that has a
    flag passes it. ``return_failed_result`` defaults to True because these
    routes inspect ``result.success`` themselves. The write waits for the
    device's turn (:func:`device_slot_key_for`) unless ``slot_key`` names
    another.
    """
    scope = await device_scope(db, device)
    return await write_through_staging(
        db,
        organization_id=scope.organization_id,
        controller_id=scope.controller_id,
        site_id=scope.site_id,
        feature=feature,
        operation=operation,
        target_id=_target(device),
        payload=payload,
        perform=perform,
        force=force,
        actor_id=actor_id,
        return_failed_result=return_failed_result,
        slot_key=slot_key or await device_slot_key_for(db, device, scope),
        answers=answers,
    )


def ports_with_the_same(settings: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    """Settings per port, as a ledger row keeps them: once for all ports that have them."""
    groups: list[dict[str, Any]] = []
    for port, config in settings.items():
        group = next((g for g in groups if g["config"] == config), None)
        if group is None:
            group = {"ports": [], "config": config}
            groups.append(group)
        group["ports"].append(port)
    return groups


async def limit_page_writes() -> None:
    """A route's dependency: its device work ends in time for the page to have the answer."""
    start_time_limit(PAGE_WRITE_SECONDS)


def _port_state(result: AdapterResult) -> str:
    """What became of a port: ``done``, ``own_settings`` (done, but it no longer follows its
    port profile), ``failed`` (refused), ``unknown`` or ``not_sent``."""
    if result.success:
        return "own_settings" if (result.data or {}).get("own_settings") else "done"
    if result.error_code in UNSETTLED_RESULT_CODES:
        return "unknown"
    return "not_sent" if result.error_code == NOT_SENT else "failed"


def why_ports_failed(done: dict[int, AdapterResult], *, in_ledger: bool = False) -> str:
    """The ports of :func:`write_switch_ports` that are not as asked, by reason; "" when all
    are. ``in_ledger``: with the device's own words (``message``), which a reply leaves out."""
    reasons: dict[tuple[str, str], list[str]] = {}
    for port, result in done.items():
        if not result.success:
            text = (in_ledger and result.message) or result.error or result.message
            why = _port_state(result).replace("_", " "), str(text)
            reasons.setdefault(why, []).append(str(port))
    return "; ".join(
        f"port {', '.join(ports)} {state}: {why}" for (state, why), ports in reasons.items()
    )


def _of_all_ports(done: dict[int, AdapterResult]) -> AdapterResult:
    """One result for the ledger row of many ports, with what became of each."""
    states = {str(port): _port_state(result) for port, result in done.items()}
    codes = [result.error_code for result in done.values() if not result.success]
    if not codes:
        return AdapterResult.ok({"ports": states}, message="The ports are as asked")
    return AdapterPartsResult(
        success=False,
        data={"ports": states},
        error=why_ports_failed(done, in_ledger=True),
        error_code=OUTCOME_UNKNOWN if "unknown" in states.values() else codes[0],
    )


async def write_switch_ports(
    db: AsyncSession,
    device: Any,
    adapter: Any,
    changes: dict[int, dict[str, Any]],
    *,
    actor_id: UUID | None,
    feature: str,
    described: dict[str, Any] | None = None,
    records: dict[int, Any] | None = None,
    seen: Any = None,
) -> dict[int, AdapterResult]:
    """Change many ports of one switch as one write, and return the result of each port.

    ``changes`` is what ``change_switch_port`` takes, by port number. The ports are read
    once, written where they are not as asked, and read back once (``seen``: what the
    adapter's ``read_switch_ports`` gave just before). The ledger has one row for the
    switch, committed before the next switch is begun: who is stopped half way has every
    switch before it on record, and asking again writes only what is not right yet. A
    switch that took a part of the changes leaves its row to be checked, with what became
    of each port. ``records`` are the ports' records: those of ports that failed are marked
    (:func:`mark_port_uncertain`).

    Raises when it is one answer for the whole switch: read-only mode, a busy controller.
    """
    if not changes:
        return {}  # the ledger has no row for nothing, and the controller no request
    done: dict[int, AdapterResult] = {}

    async def change_ports() -> AdapterResult:
        done.update(await adapter.change_switch_ports(device.mac_address, changes, seen))
        return _of_all_ports(done)

    try:
        await write_device_config(
            db,
            device,
            actor_id=actor_id,
            feature=feature,
            operation="update",
            payload={**(described or {}), "changes": ports_with_the_same(changes)},
            perform=change_ports,
        )
    except Exception as exc:
        if not isinstance(exc, AdapterOutcomeUnknownError) or all(r.success for r in done.values()):
            for port in changes:
                mark_port_uncertain((records or {}).get(port), exc)
            raise
    for port, result in done.items():
        if not result.success:
            mark_port_uncertain((records or {}).get(port), result)
    return done


async def device_action[T](
    db: AsyncSession,
    device: Any,
    *,
    actor_id: UUID | None,
    action: str,
    parameters: dict[str, Any] | None,
    perform: Callable[[], Awaitable[T]],
    recheck: Callable[[], Awaitable[None]] | None = None,
    through_gateway: bool = False,
) -> T:
    """:func:`audited_device_action` for an action on one device row.

    A reboot is refused (409) on a row that is not the box it would reach
    (``app/services/box_row.py``, where ``through_gateway`` is explained)."""
    if action == "reboot_device":
        from app.services.box_row import refuse_another_box

        await refuse_another_box(db, device, actor_id=actor_id, through_gateway=through_gateway)
    scope = await device_scope(db, device)
    return await audited_device_action(
        db,
        action=action,
        target_type="device",
        target_id=getattr(device, "id", None),
        target_name=getattr(device, "name", None) or _target(device),
        organization_id=scope.organization_id,
        site_id=scope.site_id,
        actor_id=actor_id,
        parameters={"mac": getattr(device, "mac_address", None), **(parameters or {})},
        perform=perform,
        slot_key=await device_slot_key_for(db, device, scope),
        recheck=recheck,
    )


async def write_controller_config[T](
    db: AsyncSession,
    controller_id: UUID,
    *,
    actor_id: UUID | None,
    feature: str,
    operation: str,
    payload: dict[str, Any],
    perform: Callable[[], Awaitable[T]],
    target_id: str | None = None,
    force: bool = True,
    return_failed_result: bool = True,
) -> T:
    """:func:`write_through_staging` for a controller-wide write.

    The defaults are those of :func:`write_device_config`, for the same reason.
    """
    organization_id, site_id = await controller_scope(db, controller_id)
    return await write_through_staging(
        db,
        organization_id=organization_id,
        controller_id=controller_id,
        site_id=site_id,
        feature=feature,
        operation=operation,
        target_id=target_id or str(controller_id),
        payload=payload,
        perform=perform,
        force=force,
        actor_id=actor_id,
        return_failed_result=return_failed_result,
    )


async def controller_action[T](
    db: AsyncSession,
    controller_id: UUID,
    *,
    actor_id: UUID | None,
    action: str,
    parameters: dict[str, Any] | None,
    perform: Callable[[], Awaitable[T]],
) -> T:
    """:func:`audited_device_action` for an action addressed to a controller."""
    from app.services.adapter_staging import controller_slot_key_for

    organization_id, site_id = await controller_scope(db, controller_id)
    return await audited_device_action(
        db,
        action=action,
        target_type="controller",
        target_id=controller_id,
        target_name=str(controller_id),
        organization_id=organization_id,
        site_id=site_id,
        actor_id=actor_id,
        parameters=parameters,
        perform=perform,
        slot_key=await controller_slot_key_for(db, controller_id),
    )


def _summarize(result: Any) -> Any:
    """A bounded, JSON-safe, secret-free rendering of an action's result."""
    candidate: Any = result
    if hasattr(result, "model_dump"):
        with contextlib.suppress(Exception):
            candidate = result.model_dump()
    elif hasattr(result, "__dataclass_fields__"):
        from dataclasses import asdict

        with contextlib.suppress(Exception):
            candidate = asdict(result)
    try:
        text = json.dumps(candidate, default=str)
    except (TypeError, ValueError):
        return {"type": type(result).__name__}
    safe = redact_secrets(json.loads(text)) if text.startswith(("{", "[")) else json.loads(text)
    rendered = json.dumps(safe, default=str)
    if len(rendered) > _RESULT_CAP:
        return {"truncated": True, "head": rendered[:_RESULT_CAP]}
    return safe


def _unsettled(result: Any) -> bool:
    """Whether the device's answer to an action was lost: it may have been taken."""
    code = adapter_result_field(result, "error_code")
    return isinstance(code, str) and code in UNSETTLED_RESULT_CODES


def _accepted(result: Any) -> bool:
    """False for a result the device reported as refused."""
    if adapter_result_field(result, "success") is False:
        return _unsettled(result)
    if isinstance(result, dict) and result.get("success") is False:
        return False
    return True


async def audited_device_action[T](
    db: AsyncSession | None,
    *,
    action: str,
    target_type: str,
    target_id: Any,
    target_name: str | None,
    organization_id: UUID | None,
    actor_id: UUID | None,
    perform: Callable[[], Awaitable[T]],
    parameters: dict[str, Any] | None = None,
    site_id: UUID | None = None,
    slot_key: str | None = None,
    recheck: Callable[[], Awaitable[None]] | None = None,
) -> T:
    """Run an operational device action and record it once the device accepts it, or
    may have (a result that says its answer was lost).

    ``perform`` makes the device call and its result is returned unchanged; an
    exception it raises propagates unchanged and nothing is recorded, because
    nothing was accepted. ``parameters`` must describe the action (port,
    channel, destination); secret values in it are removed before storage.
    The record is best-effort: a failed audit write is logged and never turns
    an action the device took into an error.

    ``slot_key`` names the device (every caller passes it;
    tests/services/test_device_writes_name_the_device.py checks): the action waits briefly for its turn
    (``app/core/device_slot.acquire_write_turn``), like a configuration write,
    and a device that stays busy refuses it with 503 before anything is sent.

    With the turn held, the read-only switch is read again (Postgres included), so
    the vendor gates ``perform`` meets answer on the switch as it is now, not on a
    value read before the wait; ``recheck``, the caller's own read-only refusal, runs
    again then (RO-1). The read-only switch's lock is
    held from before that read to the end of the action, so read-only mode turned on
    after the check waits for it (RO-2, ``app/core/controller_reach.py``).
    """
    from app.core.controller_reach import hold_for_write
    from app.core.device_slot import acquire_write_turn
    from app.core.runtime_flags import refresh_adapter_read_only

    turn = await acquire_write_turn(slot_key, f"an action ({action})")
    hold: Any = None
    try:
        hold = await hold_for_write(None, getattr(db, "bind", None), db)
        await refresh_adapter_read_only()
        if recheck is not None:
            await recheck()
        result = await perform()
        # Recorded before the hold and the turn are let go: a stop while they were let
        # go lost the answer of an action the device took (G03-7).
        if _accepted(result):
            await _record_action(
                db,
                action=action,
                target_type=target_type,
                target_id=target_id,
                target_name=target_name,
                organization_id=organization_id,
                site_id=site_id,
                actor_id=actor_id,
                parameters=parameters,
                result=result,
            )
    finally:
        try:
            if hold is not None:
                await hold.release()
        finally:
            await turn.release()
    return result


async def _record_action(db: AsyncSession | None, **record: Any) -> None:
    """The audit record of an action the device accepted; best-effort."""
    try:
        from app.services.audit import AuditService

        async with ledger_session(db) as ledger:
            await _log_action(AuditService(ledger), ledger, **record)
    except Exception:  # noqa: BLE001 - the action already happened on the device
        logger.warning("audit record for device action %s could not be written", record["action"])


def _automation_tags() -> list[str]:
    made_for = automation_action.get()
    return [] if made_for is None else [automation_audit_tag(*made_for)]


async def _log_action(
    audit: Any,
    ledger: AsyncSession,
    *,
    action: str,
    target_type: str,
    target_id: Any,
    target_name: str | None,
    organization_id: UUID | None,
    site_id: UUID | None,
    actor_id: UUID | None,
    parameters: dict[str, Any] | None,
    result: Any,
) -> None:
    try:
        await audit.log(
            action=f"device_action:{action}",
            resource_type=target_type,
            resource_id=target_id if isinstance(target_id, UUID) else None,
            resource_name=target_name,
            organization_id=organization_id,
            site_id=site_id,
            actor_id=actor_id,
            new_state={
                "action": action,
                "target_id": str(target_id) if target_id is not None else None,
                "parameters": redact_secrets(dict(parameters or {})),
                "result": _summarize(result),
            },
            # An automation run that was stopped reads its tag as "the device took it".
            tags=["device-action", *([] if _unsettled(result) else _automation_tags())],
        )
        await ledger.commit()
    except Exception:
        with contextlib.suppress(Exception):
            await ledger.rollback()
        raise
