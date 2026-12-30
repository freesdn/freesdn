# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The REST calls of an edge agent, and what the agent routes answer (E1680).

The heartbeat, the verify, the task report and the subnet report were always refused with
"CSRF token missing", although an agent signs in with its own key and has no cookie. Through
the real application, so every middleware is in the way as it is in service.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.cookies import ACCESS_COOKIE
from app.db.session import get_logdb_session
from app.main import app
from app.models.agents import AgentTask, RemoteAgent
from app.models.core import Site
from app.services.remote_agent import AgentNotFoundError
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    sign_in_as,
    use_session,
)

KEY = "agent-key-for-this-test"
LOAD = {"cpu_percent": 5, "memory_percent": 10, "disk_percent": 20}
REFUSED = "CSRF token missing"


@pytest.fixture
async def world(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    db = db_session
    org = await organization(db)
    site = Site(id=uuid4(), organization_id=org.id, name="Lab", slug=uuid4().hex, subnets=[])
    db.add(site)
    await db.flush()
    agent = RemoteAgent(
        agent_key=hashlib.sha256(KEY.encode()).hexdigest(),
        name="edge",
        organization_id=org.id,
        site_id=site.id,
        status="online",
        is_approved=True,
        config={"password": "typed-by-a-person", "proxy": {"token": "t-1", "port": 8080}},
    )
    db.add(agent)
    await db.flush()
    tasks = [
        AgentTask(agent_id=agent.id, task_type="scan_network", task_data={}, status=state)
        for state in ("running", "completed")
    ]
    db.add_all(tasks)
    user = await account(db, org, "org_admin")
    await db.commit()
    use_session(db, monkeypatch)

    # Heartbeats live in a database of their own, which this test does not have.
    beats = SimpleNamespace(add=lambda _row: None, flush=AsyncMock(), commit=AsyncMock())

    def stamp(row: Any) -> None:
        row.id = uuid4()

    beats.add = stamp

    async def logdb() -> Any:
        yield beats

    monkeypatch.setitem(app.dependency_overrides, get_logdb_session, logdb)
    return SimpleNamespace(db=db, site=site, agent=agent, tasks=tasks, user=user)


def _agent_calls(world: Any) -> list[tuple[str, str, dict[str, Any]]]:
    base = "/api/v1/agents"
    return [
        ("POST", f"{base}/{world.agent.id}/heartbeat", LOAD),
        ("POST", f"{base}/auth/verify", {"agent_id": str(world.agent.id), "agent_key": KEY}),
        ("PATCH", f"{base}/tasks/{world.tasks[0].id}", {"progress": 40}),
        (
            "POST",
            f"{base}/site/{world.site.id}/report-subnets",
            {"subnets": [{"cidr": "192.0.2.0/24"}]},
        ),
    ]


# --- the agent's own calls ---


async def test_an_agent_reports_with_its_own_key_and_no_cookie(world) -> None:
    """E1680: each of the four answered 403 before the key was looked at."""
    async with client_from(fresh_address()) as client:
        answers = [
            await client.request(method, path, json=body, headers={"X-Agent-Key": KEY})
            for method, path, body in _agent_calls(world)
        ]
    assert [a.status_code for a in answers] == [200] * 4, [a.text for a in answers]
    beat, verified, task, _subnets = (a.json() for a in answers)
    assert (beat["status"], beat["cpu_percent"]) == ("online", 5)
    assert verified["valid"] is True
    assert (task["status"], task["progress"]) == ("running", 40)
    await world.db.refresh(world.site)
    assert [s["cidr"] for s in world.site.subnets] == ["192.0.2.0/24"]


async def test_a_wrong_key_is_still_refused(world) -> None:
    """E1680: without the token check the key alone decides."""
    async with client_from(fresh_address()) as client:
        for method, path, body in _agent_calls(world):
            if "agent_key" in body:
                body = {**body, "agent_key": "another"}
            answer = await client.request(
                method, path, json=body, headers={"X-Agent-Key": "another"}
            )
            if path.endswith("/auth/verify"):
                assert answer.json()["valid"] is False
            else:
                assert answer.status_code in (401, 403), answer.text
                assert "gent key" in answer.text


async def test_a_browser_session_keeps_the_check_on_these_routes(world) -> None:
    """E1680: with a session cookie nothing changed, whatever key is sent along."""
    async with client_from(fresh_address()) as client:
        client.cookies.set(ACCESS_COOKIE, "a-session")
        for method, path, body in _agent_calls(world):
            answer = await client.request(method, path, json=body, headers={"X-Agent-Key": KEY})
            assert answer.status_code == 403 and REFUSED in answer.text, (path, answer.text)


async def test_what_a_person_does_with_agents_keeps_the_check(world) -> None:
    """E1680: a key header opens none of the other routes, the DELETE beside the PATCH
    included, with a session cookie and without one."""
    base = "/api/v1/agents"
    calls = [
        ("DELETE", f"{base}/tasks/{world.tasks[0].id}"),
        ("PATCH", f"{base}/{world.agent.id}"),
        ("DELETE", f"{base}/{world.agent.id}"),
        ("POST", f"{base}/{world.agent.id}/approve"),
        ("POST", f"{base}/{world.agent.id}/tasks"),
        ("POST", f"{base}/{world.agent.id}/scan"),
        ("POST", f"{base}/register"),
        ("POST", f"{base}/auth/verify/more"),
        ("PATCH", f"{base}/tasks/{world.tasks[0].id}/more"),
        ("PUT", f"{base}/{world.agent.id}/heartbeat"),
    ]
    async with client_from(fresh_address()) as client:
        for cookie in (False, True):
            if cookie:
                client.cookies.set(ACCESS_COOKIE, "a-session")
            for method, path in calls:
                answer = await client.request(method, path, headers={"X-Agent-Key": KEY})
                assert answer.status_code == 403 and REFUSED in answer.text, (method, path)


async def test_a_heartbeat_has_no_negative_counts(world) -> None:
    """E1680."""
    async with client_from(fresh_address()) as client:
        for wrong in ({"managed_devices": -1}, {"active_tasks": -5}, {"latency_ms": -3}):
            answer = await client.post(
                f"/api/v1/agents/{world.agent.id}/heartbeat",
                json={**LOAD, **wrong},
                headers={"X-Agent-Key": KEY},
            )
            assert answer.status_code == 422, (wrong, answer.text)


# --- what a person gets ---


@pytest.fixture
async def person(world, monkeypatch: pytest.MonkeyPatch) -> Any:
    sign_in_as(world.user, monkeypatch, "*")
    async with client_from(fresh_address()) as client:
        # Past the token check, as a script with a key of its own.
        client.headers["X-API-Key"] = "none"
        yield client


async def test_a_finished_task_is_not_said_to_be_cancelled(world, person) -> None:
    """E1680: the answer was "Task cancelled", and the task stayed as it was."""
    running, done = world.tasks
    answer = await person.delete(f"/api/v1/agents/tasks/{done.id}")
    assert answer.status_code == 409 and "already finished" in answer.text, answer.text
    for _twice in range(2):
        answer = await person.delete(f"/api/v1/agents/tasks/{running.id}")
        assert (answer.status_code, answer.json()["message"]) == (200, "Task cancelled")
    assert (await person.delete(f"/api/v1/agents/tasks/{uuid4()}")).status_code == 404


async def test_a_fingerprint_without_a_connection_says_so(
    world, person, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1680: the record says online, no process has the socket, and the answer was 500."""
    gone = SimpleNamespace(send_command=AsyncMock(side_effect=AgentNotFoundError("not connected")))
    registry = SimpleNamespace(
        find_connection=lambda *_a, **_kw: gone,
        register_interactive_task=lambda _task: None,
        unregister_interactive_task=lambda _task: None,
    )
    monkeypatch.setattr(
        "app.api.v1.endpoints.agents.get_agent_registry", AsyncMock(return_value=registry)
    )
    answer = await person.post(
        f"/api/v1/agents/{world.agent.id}/fingerprint", json={"ip_address": "192.0.2.20"}
    )
    assert answer.status_code == 409 and "disconnected" in answer.text, answer.text
    tasks = (await person.get(f"/api/v1/agents/{world.agent.id}/tasks")).json()
    [task] = [t for t in tasks if t["task_type"] == "fingerprint_device"]
    assert (task["status"], task["error_message"]) == ("failed", "not connected")


async def test_the_settings_of_an_agent_hide_what_is_secret(world, person) -> None:
    """E1680: FreeSDN writes nothing there and uses nothing of it; a person can, and every
    reader of agents was shown it. An edit that sends the mask back keeps the value."""
    url = f"/api/v1/agents/{world.agent.id}"
    hidden = {"password": "***", "proxy": {"token": "***", "port": 8080}}
    assert (await person.get(url)).json()["config"] == hidden

    hidden["proxy"]["port"] = 3128
    saved = await person.patch(url, json={"config": hidden})
    assert saved.status_code == 200 and saved.json()["config"] == hidden, saved.text
    await world.db.refresh(world.agent)
    assert world.agent.config == {
        "password": "typed-by-a-person",
        "proxy": {"token": "t-1", "port": 3128},
    }
    changed = {"password": "another", "proxy": {}}
    assert (await person.patch(url, json={"config": changed})).status_code == 200
    await world.db.refresh(world.agent)
    assert world.agent.config == changed


async def test_a_hidden_value_in_a_list_is_kept_or_refused(world, person):
    """The mask itself was saved as the login of an entry."""
    stored = {"devices": [{"host": "192.0.2.4", "password": "one"}, {"host": "192.0.2.5"}]}
    url = f"/api/v1/agents/{world.agent.id}"
    assert (await person.patch(url, json={"config": stored})).status_code == 200
    shown = (await person.get(url)).json()["config"]
    assert shown["devices"][0] == {"host": "192.0.2.4", "password": "***"}

    added = await person.patch(url, json={"config": {**shown, "note": "new"}})
    assert added.status_code == 200, added.text
    await world.db.refresh(world.agent)
    assert world.agent.config == {**stored, "note": "new"}

    for changed in ({"devices": shown["devices"][:1]}, {"other": {"password": "***"}}):
        refused = await person.patch(url, json={"config": changed})
        assert refused.status_code == 422 and "Enter it again" in refused.text, refused.text
    await world.db.refresh(world.agent)
    assert world.agent.config == {**stored, "note": "new"}
