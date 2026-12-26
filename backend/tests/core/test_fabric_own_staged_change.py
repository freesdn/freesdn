# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A connection does not start on the change it staged itself (E1451).

One on every staged change with a step that stages one answered its own event, each time
with a new event id, until 2,000 changes waited. From then on nobody in the organization
could stage anything.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.core import events
from app.core.events import Event
from app.core.fabric.negotiator import Connection
from app.services.adapter_staging import _publish_change_event
from tests.core.fabric_fakes import coordinated_negotiator

ORG = uuid4()
STAGED = "controller.change.staged"


def _change() -> Any:
    return SimpleNamespace(
        id=uuid4(),
        controller_id=uuid4(),
        organization_id=ORG,
        site_id=None,
        feature="network.vlan",
        operation="create",
        target_id=None,
        status="pending",
        applied_at=None,
    )


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> Any:
    """An engine whose connections each stage one change; ``said`` holds the events."""
    said: list[Event] = []
    ran: list[str] = []

    async def publish(event: Event, **_: Any) -> None:
        said.append(Event.from_dict(event.to_dict()))  # as the other workers get it

    monkeypatch.setattr(events, "get_event_bus", lambda: SimpleNamespace(publish=publish))
    engine = coordinated_negotiator(SimpleNamespace(), SimpleNamespace())

    async def run(connection: Connection, _payload: dict[str, Any]) -> dict[str, Any]:
        ran.append(connection.id)
        await _publish_change_event(_change(), event_type=STAGED)
        return {"connection_id": connection.id, "success": True, "steps": []}

    engine._run = run

    def listens(ident: str, source: str) -> Connection:
        made = Connection(
            id=ident, organization_id=UUID(str(ORG)), name=ident, source_event=source, steps=[]
        )
        engine.add_connection(made)
        return made

    async def until_quiet() -> None:
        for _ in range(12):
            if not said:
                return
            await engine.handle_event(said.pop(0))
        raise AssertionError("the connections go on without an end")

    async def person_stages() -> None:
        await _publish_change_event(_change(), event_type=STAGED)
        await until_quiet()

    return SimpleNamespace(
        engine=engine, ran=ran, listens=listens, person_stages=person_stages, quiet=until_quiet
    )


@pytest.mark.parametrize("source", [STAGED, "controller.#", "*"])
async def test_it_starts_once_for_a_person_s_change(world: Any, source: str) -> None:
    world.listens("a", source)

    await world.person_stages()
    await world.person_stages()

    assert world.ran == ["a", "a"]


async def test_two_do_not_keep_each_other_going(world: Any) -> None:
    world.listens("a", STAGED)
    world.listens("b", STAGED)

    await world.person_stages()

    # Both answer the person's change, and each answers the other's once.
    assert sorted(world.ran) == ["a", "a", "b", "b"]


async def test_a_test_run_is_no_start_either(world: Any) -> None:
    connection = world.listens("a", STAGED)

    await world.engine.run_once(connection, {})
    await world.quiet()
    await world.person_stages()  # nothing of the run is left behind

    assert world.ran == ["a", "a"]
