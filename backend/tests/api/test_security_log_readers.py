# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Who reads the audit log and the events under Security, what the roles promise, one
provider's settings.

E505: ``audit:read``, which every role down to viewer held, opened the whole audit log
and everybody's activity there, while ``/audit/logs`` asks for an administrator. Since the
project's decision of 2026-12-25 only the administrators of an organization hold it.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    CurrentUser,
    get_current_active_user,
)
from app.main import app
from app.models.core import Site
from app.services.audit import AuditService
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    signed_in,
    use_session,
)

LOGS = "/api/v1/security/audit-logs"


@pytest.fixture
async def people(db_session, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    return {
        "org": org,
        "admin": await account(db_session, org, "org_admin"),
        "viewer": await account(db_session, org, "viewer"),
        "guest": await account(db_session, org, "guest"),
    }


async def _entry(db_session, people: dict[str, Any], actor: Any, site: Site | None = None) -> str:
    entry = await AuditService(db_session).log(
        action="update",
        resource_type="device",
        resource_name="Core switch",
        organization_id=people["org"].id,
        site_id=site.id if site else None,
        actor_id=actor.id,
    )
    return str(entry.id)


@pytest.mark.parametrize("role", ["viewer", "guest"])
async def test_the_audit_log_is_for_administrators(db_session, people, role: str) -> None:
    """E505."""
    entry = await _entry(db_session, people, people["admin"])
    async with signed_in(people[role]) as client:
        assert (await client.get(LOGS)).status_code == 403
        assert (await client.get(f"{LOGS}/{entry}")).status_code == 403
        other = await client.get(f"/api/v1/security/user/{people['admin'].id}/activity")
        assert other.status_code == 403
    async with signed_in(people["admin"]) as client:
        listed = await client.get(LOGS)
        assert entry in [row["id"] for row in listed.json()["items"]]
        assert (await client.get(f"{LOGS}/{entry}")).status_code == 200
        other = await client.get(f"/api/v1/security/user/{people[role].id}/activity")
        assert other.status_code == 200, other.text


@pytest.mark.parametrize("role", ["viewer", "guest"])
async def test_everybody_reads_their_own_activity(db_session, people, role: str) -> None:
    """E505."""
    await _entry(db_session, people, people[role])
    async with signed_in(people[role]) as client:
        own = await client.get(f"/api/v1/security/user/{people[role].id}/activity")
    assert own.status_code == 200, own.text
    assert "Core switch" in own.text


async def test_an_activity_leaves_out_sites_the_reader_may_not_see(
    db_session, people, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E505: the activity took no notice of the site grants."""
    viewer = people["viewer"]
    sites = [
        Site(id=uuid4(), organization_id=people["org"].id, name=name, slug=uuid4().hex)
        for name in ("Granted", "Other")
    ]
    db_session.add_all(sites)
    await db_session.flush()
    seen, hidden = [await _entry(db_session, people, viewer, site) for site in sites]
    without_site = await _entry(db_session, people, viewer)

    principal = CurrentUser(viewer, permissions=["audit:read"], accessible_site_ids={sites[0].id})
    monkeypatch.setitem(app.dependency_overrides, get_current_active_user, lambda: principal)
    async with client_from(fresh_address()) as client:
        answer = await client.get(f"/api/v1/security/user/{viewer.id}/activity")
    assert answer.status_code == 200, answer.text
    assert seen in answer.text and without_site in answer.text
    assert hidden not in answer.text


async def test_a_limited_key_needs_the_permission_for_its_owners_activity(
    db_session, people, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E505: one's own activity needs no permission of a person, but still one of a key
    made for something else."""
    admin = people["admin"]
    for permission, status in (("device:read", 403), ("audit:read", 200)):
        principal = CurrentUser(admin, permissions=[permission], scoped=True)
        monkeypatch.setitem(
            app.dependency_overrides, get_current_active_user, lambda who=principal: who
        )
        async with client_from(fresh_address()) as client:
            answer = await client.get(f"/api/v1/security/user/{admin.id}/activity")
        assert answer.status_code == status, answer.text


@pytest.mark.parametrize("role", ["site_admin", "operator", "viewer", "guest"])
async def test_the_security_events_are_for_administrators(db_session, people, role: str) -> None:
    """They hold the e-mail, address and browser of everybody in the organization. Neither
    the pages nor the live events hand them to anybody else."""
    from app.core.ws_rbac import user_can_subscribe

    pages = ["events", f"events/{uuid4()}", "summary", "anomalies"]
    reader = await account(db_session, people["org"], role)
    async with signed_in(reader) as client:
        got = [(await client.get(f"/api/v1/security/{page}")).status_code for page in pages]
    assert got == [403] * len(pages)
    async with signed_in(people["admin"]) as client:
        got = [(await client.get(f"/api/v1/security/{page}")).status_code for page in pages]
    assert got == [200, 404, 200, 200]
    for pattern in ("security.alert", "audit.log"):
        for user, may in ((reader, False), (people["admin"], True)):
            principal = CurrentUser(user, permissions=DEFAULT_ROLE_PERMISSIONS[user.role])
            assert user_can_subscribe(principal, pattern) == may


async def test_the_role_descriptions_promise_what_the_routes_allow(db_session, people) -> None:
    """E498: the viewer's promised the audit logs, which are an administrator's; the
    security events, which it did read, no role named."""
    async with signed_in(people["admin"]) as client:
        listed = await client.get("/api/v1/roles/")
    texts = {row["slug"]: row["description"].lower() for row in listed.json()["items"]}
    readers = {r: await account(db_session, people["org"], r) for r in ("site_admin", "operator")}
    for role in ("site_admin", "operator", "viewer", "guest"):
        async with signed_in(readers.get(role) or people[role]) as client:
            log = (await client.get(LOGS)).status_code
            events = (await client.get("/api/v1/security/events")).status_code
        assert ("audit log" in texts[role]) == (log == 200), role
        assert ("security event" in texts[role]) == (events == 200), role


async def test_one_notification_provider_is_for_administrators_like_the_list(
    db_session, people
) -> None:
    """E507: the list and every change asked for an administrator, the single one did not."""
    async with signed_in(people["admin"]) as client:
        made = await client.post(
            "/api/v1/notifications/providers",
            json={
                "name": "Ops",
                "provider_type": "generic_webhook",
                "config": {"url": "https://hooks.example.com/ops"},
            },
        )
        assert made.status_code == 201, made.text
        url = f"/api/v1/notifications/providers/{made.json()['id']}"
        assert (await client.get(url)).status_code == 200
    async with signed_in(people["viewer"]) as client:
        assert (await client.get(url)).status_code == 403


def test_the_rollout_stages_say_what_the_last_one_takes() -> None:
    """E507: stages of 10 and 20 percent reach every device."""
    from app.schemas.enterprise import RolloutStage

    text = RolloutStage.model_json_schema()["properties"]["percent"]["description"]
    assert "last stage also takes every device the stages leave over" in text
