# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E955: changes to who may get in, and to what they belong to, that left no record.

A password set through a reset link, MFA switched on or off, sessions ended, and SSO
providers, sites and custom roles made, changed and deleted. Each has one row now, with
who, what and from where, and never a secret.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import pyotp
import pytest
from sqlalchemy import select

from app.core.security import create_access_token
from app.models.core import User, UserSession
from app.models.security_audit import AuditLogRecord, SecurityEventRecord
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    organization,
    signed_in,
    use_session,
)

SECRET = "Never-In-A-Record-7!"


@pytest.fixture
async def admin(db_session, monkeypatch: pytest.MonkeyPatch) -> User:
    use_session(db_session, monkeypatch)
    return await account(db_session, await organization(db_session), "org_admin")


async def _records(db_session, user: User, pattern: str) -> list[AuditLogRecord]:
    rows = await db_session.scalars(
        select(AuditLogRecord)
        .where(
            AuditLogRecord.organization_id == user.organization_id,
            AuditLogRecord.action.like(pattern),
        )
        .order_by(AuditLogRecord.timestamp)
    )
    return list(rows)


async def _events(db_session, user: User) -> list[str]:
    rows = await db_session.scalars(
        select(SecurityEventRecord.event_type).where(
            SecurityEventRecord.user_id == user.id,
            SecurityEventRecord.event_type != "login_success",
        )
    )
    return list(rows)


def _text(rows: list[AuditLogRecord]) -> str:
    return json.dumps(
        [[row.changes, row.extra_metadata, row.resource_name, row.tags] for row in rows],
        default=str,
    )


@pytest.mark.parametrize(
    ("change", "action", "event", "how"),
    [
        ("reset", "password_reset", "password_reset", "reset_link"),
        ("mfa_on", "mfa_enable", "mfa_enabled", "mfa"),
        ("mfa_off", "mfa_disable", "mfa_disabled", "password"),
        ("everywhere", "logout_all", "session_revoked", "session"),
    ],
)
async def test_a_change_of_the_own_sign_in_is_recorded(
    db_session, admin, change: str, action: str, event: str, how: str
) -> None:
    """E955: whoever took over an account changed these without a trace."""
    address = fresh_address()
    said: list[str] = [PASSWORD, SECRET]
    async with signed_in(admin, address) as client:
        if change == "reset":
            token = create_access_token(
                subject=str(admin.id),
                token_version=admin.token_version,
                extra_claims={"type": "password_reset"},
            )
            said.append(token)
            answer = await client.post(
                "/api/v1/auth/password/reset", json={"token": token, "new_password": SECRET}
            )
        elif change == "mfa_on":
            proof = {"password": PASSWORD}
            setup = (await client.post("/api/v1/auth/mfa/setup", json=proof)).json()
            said += [setup["secret"], *setup["backup_codes"]]
            code = pyotp.TOTP(setup["secret"]).now()
            answer = await client.post("/api/v1/auth/mfa/enable", json={"code": code})
        elif change == "mfa_off":
            admin.mfa_enabled = True  # switching off what is off is refused (E1687)
            await db_session.commit()
            answer = await client.post("/api/v1/auth/mfa/disable", json={"password": PASSWORD})
        else:
            answer = await client.post("/api/v1/auth/logout-all")
    assert answer.status_code == 200, answer.text

    [row] = await _records(db_session, admin, action)
    assert (row.actor_id, row.actor_email) == (str(admin.id), admin.email)
    assert (row.ip_address, row.status, row.tags) == (address, "success", ["auth", how])
    assert await _events(db_session, admin) == [event]
    assert not [value for value in said if value in _text([row])]


async def test_a_refused_change_is_not_recorded_as_done(db_session, admin) -> None:
    async with signed_in(admin) as client:
        wrong = await client.post("/api/v1/auth/mfa/disable", json={"password": "wrong"})
        link = await client.post(
            "/api/v1/auth/password/reset", json={"token": "x" * 40, "new_password": SECRET}
        )
    assert (wrong.status_code, link.status_code) == (400, 400)
    [row] = await _records(db_session, admin, "mfa_%")
    assert (row.action, row.status) == ("mfa_change", "failure")
    assert await _events(db_session, admin) == ["mfa_failed"]
    assert await _records(db_session, admin, "password_reset") == []


async def test_ending_one_session_is_recorded_once(db_session, admin) -> None:
    """E955: and says which. Ending it again ends nothing."""
    async with signed_in(admin) as client, signed_in(admin):
        listed = (await client.get("/api/v1/auth/sessions")).json()["sessions"]
        own = await db_session.scalar(
            select(UserSession.id)
            .where(UserSession.user_id == admin.id)
            .order_by(UserSession.created_at)
            .limit(1)
        )
        [other] = [row["id"] for row in listed if row["id"] != str(own)]
        for _ in range(2):
            answer = await client.delete(f"/api/v1/auth/sessions/{other}")
            assert answer.status_code == 200, answer.text
        nobodys = await client.delete(f"/api/v1/auth/sessions/{uuid4()}")
    assert nobodys.status_code == 404

    [row] = await _records(db_session, admin, "session_revoke")
    assert (row.actor_id, row.changes) == (str(admin.id), {"session_id": other})
    assert await _events(db_session, admin) == ["session_revoked"]


async def test_the_life_of_an_sso_provider_is_recorded(db_session, admin) -> None:
    """E955: a provider decides who signs in and as what. The secret is named when it
    changes and never shown; neither is where the provider lives."""
    address = fresh_address()
    body = {
        "name": "Directory",
        "slug": f"dir-{uuid4().hex[:8]}",
        "protocol": "oidc",
        "status": "active",
        "oidc_issuer": "https://idp.example.invalid/realm",
        "oidc_client_id": "console",
        "oidc_client_secret": SECRET,
        "organization_id": str(admin.organization_id),
    }
    async with signed_in(admin, address) as client:
        made = await client.post("/api/v1/auth/sso/providers", json=body)
        assert made.status_code == 201, made.text
        path = f"/api/v1/auth/sso/providers/{made.json()['id']}"
        changed = await client.patch(
            path,
            json={
                "name": "Directory",
                "oidc_client_secret": SECRET + "2",
                "default_role": "operator",
            },
        )
        gone = await client.delete(path)
    assert (changed.status_code, gone.status_code) == (200, 204), changed.text

    rows = await _records(db_session, admin, "sso_provider.%")
    assert [(row.action, row.resource_type, row.resource_name) for row in rows] == [
        (f"sso_provider.{what}", "sso_provider", "Directory")
        for what in ("create", "update", "delete")
    ]
    assert {(row.resource_id, row.actor_id, row.ip_address) for row in rows} == {
        (made.json()["id"], str(admin.id), address)
    }
    # The name was sent and is the same: not a change.
    assert rows[1].changes == {"changed": ["default_role", "oidc_client_secret"]}
    assert SECRET not in _text(rows) and "idp.example.invalid" not in _text(rows)


async def test_the_life_of_a_site_is_recorded(db_session, admin) -> None:
    """E955."""
    address = fresh_address()
    async with signed_in(admin, address) as client:
        made = await client.post(
            "/api/v1/sites/", json={"name": "Branch", "slug": f"b-{uuid4().hex[:8]}"}
        )
        assert made.status_code == 201, made.text
        path = f"/api/v1/sites/{made.json()['id']}"
        changed = await client.patch(path, json={"name": "Branch", "city": "Utrecht"})
        gone = await client.delete(path)
    assert (changed.status_code, gone.status_code) == (200, 204), changed.text

    rows = await _records(db_session, admin, "site.%")
    assert [(row.action, row.resource_type, row.resource_name) for row in rows] == [
        (f"site.{what}", "site", "Branch") for what in ("create", "update", "delete")
    ]
    assert {(str(row.site_id), row.actor_id, row.ip_address) for row in rows} == {
        (made.json()["id"], str(admin.id), address)
    }
    assert rows[1].changes == {"changed": ["city"]}


async def test_the_life_of_an_organization_is_recorded(db_session, admin) -> None:
    """E1006: who made it, switched it off and deleted it was nowhere. Its settings are
    named and not shown."""
    platform = await account(db_session, None, "super_admin")
    address = fresh_address()
    slug = f"o-{uuid4().hex[:8]}"
    async with signed_in(platform, address) as client:
        made = await client.post("/api/v1/organizations/", json={"name": "Branch", "slug": slug})
        assert made.status_code == 201, made.text
        taken = await client.post("/api/v1/organizations/", json={"name": "Copy", "slug": slug})
        path = f"/api/v1/organizations/{made.json()['id']}"
        changes = [
            {"name": "Branch", "contact_phone": "555 0100", "settings": {"note": SECRET}},
            {"name": "Branch", "is_active": False},
            {"is_active": True},
        ]
        changed = [await client.patch(path, json=body) for body in changes]
        gone = await client.delete(path)
    assert [a.status_code for a in (taken, *changed, gone)] == [409, 200, 200, 200, 204]

    rows = list(
        await db_session.scalars(
            select(AuditLogRecord)
            .where(AuditLogRecord.actor_id == str(platform.id))
            .where(AuditLogRecord.action.like("organization.%"))
            .order_by(AuditLogRecord.timestamp)
        )
    )
    assert [(row.action.removeprefix("organization."), row.changes) for row in rows] == [
        ("create", None),
        ("update", {"changed": ["contact_phone", "settings"]}),
        ("update", {"changed": ["is_active"], "is_active": False}),
        ("update", {"changed": ["is_active"], "is_active": True}),
        ("delete", None),
    ]
    assert {
        (row.resource_type, row.resource_name, str(row.organization_id), row.ip_address)
        for row in rows
    } == {("organization", "Branch", made.json()["id"], address)}
    assert SECRET not in _text(rows)


async def test_an_organizations_own_administrator_is_recorded_too(db_session, admin) -> None:
    """E1006: and a refused change is no change."""
    path = f"/api/v1/organizations/{admin.organization_id}"
    async with signed_in(admin) as client:
        refused = await client.patch(path, json={"is_active": False})
        saved = await client.patch(path, json={"description": "Head office"})
    assert (refused.status_code, saved.status_code) == (403, 200), saved.text
    [row] = await _records(db_session, admin, "organization.%")
    assert (row.actor_id, row.changes) == (str(admin.id), {"changed": ["description"]})


async def test_the_life_of_a_custom_role_is_recorded(db_session, admin) -> None:
    """E955: with the permissions before and after, which is what a role is."""
    async with signed_in(admin) as client:
        made = await client.post(
            "/api/v1/roles", json={"name": "Night shift", "permissions": ["device:read"]}
        )
        assert made.status_code == 201, made.text
        path = f"/api/v1/roles/{made.json()['id']}"
        changed = await client.patch(
            path, json={"name": "Night shift", "permissions": ["device:read", "site:read"]}
        )
        gone = await client.delete(path)
        missing = await client.delete(path)
    assert (changed.status_code, gone.status_code, missing.status_code) == (200, 204, 404)

    rows = await _records(db_session, admin, "role.%")
    assert [(row.action, row.resource_name) for row in rows] == [
        ("role.create", "Night shift"),
        ("role.update", "Night shift"),
        ("role.delete", "Night shift"),
    ]
    assert {(row.resource_id, row.actor_id) for row in rows} == {(made.json()["id"], str(admin.id))}
    assert rows[0].changes == {"permissions": ["device:read"]}
    assert rows[1].changes == {
        "changed": ["permissions"],
        "permissions": {"old": ["device:read"], "new": ["device:read", "site:read"]},
    }


async def test_a_lost_record_stops_no_change(
    db_session, admin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E955: as with every audit row."""
    from app.services.audit import AuditService

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("the audit log")

    async with signed_in(admin) as client:
        monkeypatch.setattr(AuditService, "persist_record", broken)
        site = await client.post(
            "/api/v1/sites/", json={"name": "Branch", "slug": f"b-{uuid4().hex[:8]}"}
        )
        role = await client.post("/api/v1/roles", json={"name": "Night shift"})
        everywhere = await client.post("/api/v1/auth/logout-all")
    codes = [answer.status_code for answer in (site, role, everywhere)]
    assert codes == [201, 201, 200], site.text


async def test_a_reset_link_is_used_without_being_signed_in(db_session, admin) -> None:
    """E955: the row names the account itself, from the address the link was used at."""
    address = fresh_address()
    token = create_access_token(
        subject=str(admin.id),
        token_version=admin.token_version,
        extra_claims={"type": "password_reset"},
    )
    async with client_from(address) as client:
        answer = await client.post(
            "/api/v1/auth/password/reset", json={"token": token, "new_password": SECRET}
        )
    assert answer.status_code == 200, answer.text
    [row] = await _records(db_session, admin, "password_reset")
    assert (row.actor_id, row.ip_address) == (str(admin.id), address)


async def test_the_activity_summary_says_who_did_it(db_session, admin) -> None:
    """E962: the answer had a list by person, and it was always empty."""
    async with signed_in(admin) as client:
        for number in range(2):
            role = await client.post("/api/v1/roles", json={"name": f"Shift {number}"})
            assert role.status_code == 201, role.text
        answer = await client.get(
            "/api/v1/audit/summary/activity",
            params={"start_date": "2020-01-01T00:00:00Z", "end_date": "2100-01-01T00:00:00Z"},
        )
    assert answer.status_code == 200, answer.text
    said = answer.json()
    assert said["by_actor"][admin.email] >= 2
    assert sum(said["by_actor"].values()) == said["total_events"]
