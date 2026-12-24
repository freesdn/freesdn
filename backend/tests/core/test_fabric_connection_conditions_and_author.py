# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A connection runs on the events its conditions name, or on none (E481), names events
that exist as a pattern, and sends nothing for an author who was deactivated.

Conditions in a form nobody reads ({"all": [...]}, the example its own page showed) were
read as "no conditions", so the steps ran on every event.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.api.v1.endpoints import fabric as routes
from app.core.dependencies import CurrentUser
from app.core.fabric.execution import OperationResult
from app.core.fabric.negotiator import Connection, ConnectionStep
from app.core.fabric.operations import Operation, OperationTier
from app.core.fabric.registry import fabric_registry
from app.core.fabric.runtime import fabric_permission_checker
from app.models.core import Organization, Site, User
from app.models.fabric import Connection as ConnectionRow
from app.models.security_audit import AuditLogRecord
from app.services.fabric_connections import ConnectionPermissionError, FabricConnectionService
from tests.core.fabric_fakes import coordinated_negotiator

VENDOR = {"field": "vendor", "operator": "eq", "value": "omada"}
#: What was stored and ran on every event, or on an "or" nobody asked for.
UNREADABLE = [
    {"all": [VENDOR]},
    {"logic": "and"},
    {"logic": "and", "conditions": {"vendor": "omada"}},
    {"logic": "nor", "conditions": [VENDOR, VENDOR]},
    {"logic": "or", "conditions": [VENDOR, {"logic": "and", "conditions": []}]},
    {"logic": "or", "conditions": [VENDOR, {"logic": "AND", "conditions": [VENDOR]}]},
]


#: What a form without any condition sends: no conditions.
NONE = {"logic": "and", "conditions": []}


class _Event:
    def __init__(self, org: Any, **payload: Any) -> None:
        self.id = str(uuid4())
        self.event_type = "device.status.changed"
        self.payload = payload
        self.organization_id = org


class _Registry:
    def __init__(self, op: Operation) -> None:
        self.op = op

    def get_operation(self, _op_id: str) -> Operation:
        return self.op


@pytest.fixture(autouse=True)
def _module_is_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.modules.enablement.is_module_explicitly_disabled", AsyncMock(return_value=False)
    )
    monkeypatch.setattr("app.core.site_access.resolve_actor_site_grants", AsyncMock())


def _engine(org: Any, *, conditions: Any = None, actor: Any = None, checker: Any = None) -> Any:
    """A connection to one notify-like step: what it sent, and the runs that were stored."""
    sent: list[Any] = []
    recorded: list[dict[str, Any]] = []

    async def _send(ctx: Any) -> OperationResult:
        sent.append(ctx.trigger)
        return OperationResult.ok()

    async def _record(_conn: Any, run: dict[str, Any], _type: str, _payload: Any) -> None:
        recorded.append(run)

    op = Operation(
        id="fabric.notify",
        title="Notify",
        handler=_send,
        tier=OperationTier.NATIVE,
        provider_id="fabric",
    )
    engine = coordinated_negotiator(
        registry=_Registry(op),
        permission_checker=checker,
        session_factory=lambda: None,
        run_recorder=_record,
    )
    connection = Connection(
        id="c1",
        organization_id=org,
        name="Notify",
        source_event="device.#",
        steps=[ConnectionStep("fabric.notify")],
        conditions=conditions,
        actor_id=actor,
    )
    engine.add_connection(connection)
    return SimpleNamespace(engine=engine, connection=connection, sent=sent, recorded=recorded)


@pytest.mark.parametrize("conditions", UNREADABLE)
async def test_stored_conditions_nobody_can_read_match_no_event(conditions, caplog) -> None:
    """E481: they ran the steps on every event. Said once in the log, and once as a failed
    run, where the connection's page shows an error."""
    org = uuid4()
    f = _engine(org, conditions=conditions)
    with caplog.at_level(logging.WARNING, logger="app.core.fabric.negotiator"):
        for vendor in ("omada", "mikrotik", "omada"):
            await f.engine.handle_event(_Event(org, vendor=vendor))
    assert f.sent == []
    assert len([r for r in caplog.records if "runs on no event" in r.message]) == 1
    assert [run["success"] for run in f.recorded] == [False]
    assert "it will not run on any event" in f.recorded[0]["error"]


@pytest.mark.parametrize("conditions", [None, {}, NONE])
async def test_no_conditions_still_mean_every_event(conditions) -> None:
    org = uuid4()
    f = _engine(org, conditions=conditions)
    for vendor in ("omada", "mikrotik"):
        await f.engine.handle_event(_Event(org, vendor=vendor))
    assert len(f.sent) == 2


async def test_conditions_that_can_be_read_choose_the_event() -> None:
    org = uuid4()
    nested = {"logic": "and", "conditions": [VENDOR, {"logic": "or", "conditions": [VENDOR]}]}
    f = _engine(org, conditions=nested)
    for vendor in ("omada", "mikrotik"):
        await f.engine.handle_event(_Event(org, vendor=vendor))
    assert [t["vendor"] for t in f.sent] == ["omada"]


async def test_corrected_conditions_run_again_and_a_new_mistake_is_said_again() -> None:
    org = uuid4()
    f = _engine(org, conditions=UNREADABLE[0])
    await f.engine.handle_event(_Event(org, vendor="omada"))
    f.connection.conditions = {"logic": "and", "conditions": [VENDOR]}
    f.engine.add_connection(f.connection)
    await f.engine.handle_event(_Event(org, vendor="omada"))
    f.connection.conditions = UNREADABLE[1]
    f.engine.add_connection(f.connection)
    await f.engine.handle_event(_Event(org, vendor="omada"))
    assert len(f.sent) == 1
    assert [run["success"] for run in f.recorded] == [False, True, False]


# ── saving ──────────────────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def admin(db_session, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(routes, "_sync_engine", AsyncMock())
    org = Organization(name="connections", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    user = User(
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex,
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    return SimpleNamespace(row=user, org=org.id, user=CurrentUser(user=user, permissions=["*"]))


def _body(**values: Any) -> dict[str, Any]:
    steps = [{"operation_id": "fabric.log", "params": {"message": "x"}}]
    return {"name": "Log", "source_event": "device.status.changed", "steps": steps, **values}


async def _create(db: Any, admin: Any, **values: Any) -> dict[str, Any]:
    return await routes.create_connection(
        routes.ConnectionCreate(**_body(**values)), current_user=admin.user, db=db
    )


@pytest.mark.parametrize(
    "conditions",
    [
        *UNREADABLE,
        {"logic": "and", "conditions": [{"all": [VENDOR]}]},
        {"logic": "and", "conditions": [{"field": "vendor", "operator": "eq"}]},
        {"logic": "and", "conditions": [{"field": "vendor", "operator": "is", "value": "x"}]},
    ],
)
async def test_such_conditions_are_refused_when_saved(db_session, admin, conditions) -> None:
    """E481: create and update, with the form they need."""
    with pytest.raises(HTTPException) as refused:
        await _create(db_session, admin, conditions=conditions)
    assert refused.value.status_code == 400
    text = str(refused.value.detail)
    assert '"conditions": [{"field"' in text or "eq, ne" in text

    saved = await _create(db_session, admin)
    with pytest.raises(HTTPException) as refused:
        await routes.update_connection(
            saved["id"],
            routes.ConnectionUpdate(conditions=conditions),
            current_user=admin.user,
            db=db_session,
        )
    assert refused.value.status_code == 400
    stored = await db_session.scalar(
        select(ConnectionRow.conditions).where(ConnectionRow.id == saved["id"])
    )
    assert stored is None


@pytest.mark.parametrize(
    "conditions",
    [
        None,
        {},
        NONE,
        {"conditions": [VENDOR]},
        {"logic": "or", "conditions": [{"field": "site_id", "operator": "exists"}]},
    ],
)
async def test_conditions_that_can_be_read_are_saved(db_session, admin, conditions) -> None:
    saved = await _create(db_session, admin, conditions=conditions)
    assert saved["conditions"] == conditions


@pytest.mark.parametrize("source", ["#", ".*", "device.*.changed", "de*", " device.updated"])
async def test_a_source_no_event_can_match_is_refused(db_session, admin, source) -> None:
    """It was saved and never ran."""
    with pytest.raises(HTTPException) as refused:
        await _create(db_session, admin, source_event=source)
    assert refused.value.status_code == 400
    assert "matches no event" in str(refused.value.detail)


@pytest.mark.parametrize("source", ["*", "device.*", "device.#", "plugin.acme.door-opened"])
async def test_a_pattern_or_a_name_outside_the_catalog_is_saved(db_session, admin, source) -> None:
    saved = await _create(db_session, admin, source_event=source)
    assert saved["source_event"] == source


# ── the author ──────────────────────────────────────────────────────────────


async def test_a_deactivated_authors_connection_sends_nothing(
    db_session, admin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Notify, log and webhook declare no permission, so nobody asked for the author."""

    @contextlib.asynccontextmanager
    async def _factory() -> AsyncIterator[Any]:
        yield db_session

    monkeypatch.setattr("app.db.session.async_session_factory", _factory)
    f = _engine(admin.org, actor=admin.row.id, checker=fabric_permission_checker)
    await f.engine.handle_event(_Event(admin.org))
    assert len(f.sent) == 1

    admin.row.is_active = False
    await db_session.commit()
    await f.engine.handle_event(_Event(admin.org))
    assert len(f.sent) == 1
    step = f.recorded[-1]["steps"][0]
    assert (step["success"], step["error_code"]) == (False, "PERMISSION_DENIED")
    assert "author is no longer active" in step["error"]
    assert "can take it over by saving it" in step["error"]


async def _user(db: Any, org: Any, role: str, **access: Any) -> CurrentUser:
    row = User(
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex,
        organization_id=org,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    db.add(row)
    await db.commit()
    return CurrentUser(user=row, **{"permissions": ["*"], **access})


async def _row(db: Any, connection_id: Any) -> ConnectionRow:
    return (
        await db.execute(
            select(ConnectionRow)
            .where(ConnectionRow.id == connection_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def test_a_connection_acts_as_whoever_saved_it_last(db_session, admin) -> None:
    """As an automation rule: it went on acting as the one who created it, so the changes
    of a second administrator ran with the first one's rights, and stopped with them."""
    saved = await _create(db_session, admin)
    row = await _row(db_session, saved["id"])
    acts_as = FabricConnectionService.to_engine_connection
    assert acts_as(row).actor_id == admin.user.id

    second = await _user(db_session, admin.org, "org_admin")
    for change in ({"name": "Renamed"}, {"cooldown_seconds": 5}):
        await routes.update_connection(
            saved["id"], routes.ConnectionUpdate(**change), current_user=second, db=db_session
        )
    row = await _row(db_session, saved["id"])
    assert (row.created_by, acts_as(row).actor_id) == (second.id, second.id)
    # Whose it was before is kept, once: the row itself no longer says it.
    logged = await db_session.scalars(
        select(AuditLogRecord).where(AuditLogRecord.resource_id == str(row.id))
    )
    assert [(entry.actor_id, entry.changes) for entry in logged] == [
        (
            str(second.id),
            {"created_by": {"old": str(admin.user.id), "new": str(second.id)}},
        )
    ]


async def test_an_upgrade_does_not_change_whose_rights_are_used(db_session, admin) -> None:
    """Until 27.01 a rename or a click on the switch by a second administrator wrote
    ``updated_by``, and the connection went on acting as the one who made it."""
    second = await _user(db_session, admin.org, "org_admin")
    saved = await _create(db_session, admin)
    row = await _row(db_session, saved["id"])
    row.updated_by = second.id
    await db_session.commit()
    row = await _row(db_session, saved["id"])
    assert FabricConnectionService.to_engine_connection(row).actor_id == admin.user.id


@pytest_asyncio.fixture
async def gate(db_session, admin, monkeypatch: pytest.MonkeyPatch):
    """A stored connection that opens a gate at the site ``theirs``."""
    sites = [Site(name=n, slug=uuid4().hex, organization_id=admin.org) for n in ("mine", "theirs")]
    db_session.add_all(sites)
    await db_session.commit()
    mine, theirs = (site.id for site in sites)
    author = admin.user.id
    op = Operation(
        id="acme.open", title="Open", permission="acme:open", live_action=True, provider_id="acme"
    )
    monkeypatch.setattr(fabric_registry, "get_operation", lambda _id: op)
    row = ConnectionRow(
        organization_id=admin.org,
        name="Gate",
        enabled=True,
        source_event="device.status.changed",
        steps=[{"operation_id": "acme.open", "params": {"site_id": str(theirs)}}],
        cooldown_seconds=0,
        created_by=author,
        updated_by=author,
    )
    db_session.add(row)
    await db_session.commit()
    return SimpleNamespace(id=row.id, org=admin.org, mine=mine, theirs=theirs, author=author)


async def test_who_takes_a_connection_over_is_asked_for_its_steps(db_session, gate) -> None:
    """Its next run is theirs: every step of it, on the sites they were granted."""
    service = FabricConnectionService(db_session)
    allowed = {"permissions": ["acme:open"]}
    for access, text in (
        ({"permissions": ["device:read"]}, "you lack permission 'acme:open'"),
        ({**allowed, "accessible_site_ids": {gate.mine}}, "the site of its site_id"),
        (
            {
                **allowed,
                "accessible_site_ids": {gate.theirs},
                "site_access_levels": {gate.theirs: "read"},
            },
            "the site of its site_id",
        ),
    ):
        user = await _user(db_session, gate.org, "site_admin", **access)
        for change in ({"name": "Mine now"}, {"enabled": True}, {"cooldown_seconds": 5}):
            with pytest.raises(ConnectionPermissionError, match=text):
                await service.update(gate.id, gate.org, user, **change)
        await db_session.rollback()
        await db_session.refresh(user.user)
        assert (await _row(db_session, gate.id)).created_by == gate.author
        # They can still stop it: left off, it acts as nobody, and is not theirs.
        stopped = await service.update(gate.id, gate.org, user, enabled=False)
        assert stopped is not None and stopped.enabled is False
        assert stopped.created_by == gate.author
        await db_session.rollback()

    granted = await _user(
        db_session, gate.org, "site_admin", **allowed, accessible_site_ids={gate.theirs}
    )
    taken = await service.update(gate.id, gate.org, granted, name="Mine now")
    assert taken is not None and taken.created_by == granted.id


@pytest.mark.parametrize("field", ["name", "enabled", "cooldown_seconds"])
async def test_a_null_for_what_a_connection_always_has_is_refused(
    db_session, admin, field: str
) -> None:
    """E975: it went to the database, which refused it, and the edit answered 500. What
    can be empty is still cleared, and a field left out keeps its value."""
    with pytest.raises(ValidationError, match="cannot be null"):
        routes.ConnectionUpdate(**{field: None})

    saved = await _create(db_session, admin, description="old")
    edited = await routes.update_connection(
        saved["id"],
        routes.ConnectionUpdate(description=None),
        current_user=admin.user,
        db=db_session,
    )
    assert (edited["name"], edited["enabled"], edited["description"]) == ("Log", True, None)
