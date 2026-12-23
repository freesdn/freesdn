# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an API key may do to API keys, and the records of changes that had none.

E504: a key made another key, so one that expires tomorrow made one that never does.
An account with a password and an agent with its own key outlived it the same way.
E497: API keys, credentials, controllers and a user's sites changed without a record.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS
from app.models.agents import RemoteAgent
from app.models.api_keys import APIKey, generate_api_key
from app.models.core import Credential, Site, User
from app.models.security_audit import AuditLogRecord
from tests.account_helpers import (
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
    return await account(db_session, await organization(db_session), "super_admin")


async def _key(
    db_session, user: User, name: str, scopes: list[str] | None = None
) -> tuple[APIKey, str]:
    raw, prefix, key_hash = generate_api_key()
    key = APIKey(
        id=uuid4(),
        user_id=user.id,
        name=name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=scopes or [],
        is_active=True,
    )
    db_session.add(key)
    await db_session.flush()
    return key, raw


async def _site(db_session, user: User, name: str = "Branch") -> Site:
    site = Site(id=uuid4(), organization_id=user.organization_id, name=name, slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    return site


async def _records(db_session, user: User, prefix: str) -> list[AuditLogRecord]:
    rows = await db_session.scalars(
        select(AuditLogRecord)
        .where(
            AuditLogRecord.organization_id == user.organization_id,
            AuditLogRecord.action.like(prefix + "%"),
        )
        .order_by(AuditLogRecord.timestamp)
    )
    return list(rows)


def _text(rows: list[AuditLogRecord]) -> str:
    return json.dumps(
        [[row.changes, row.extra_metadata, row.resource_name] for row in rows], default=str
    )


async def test_an_api_key_cannot_make_another(db_session, admin) -> None:
    """E504."""
    _, raw = await _key(db_session, admin, "short-lived")
    async with client_from(fresh_address()) as client:
        answer = await client.post(
            "/api/v1/api-keys/", headers={"X-API-Key": raw}, json={"name": "lasting", "scopes": []}
        )
    assert answer.status_code == 403, answer.text
    assert "Sign in to create an API key; an API key cannot create another" in answer.text
    names = await db_session.scalars(select(APIKey.name).where(APIKey.user_id == admin.id))
    assert list(names) == ["short-lived"]


async def test_an_api_key_sees_and_ends_only_itself(db_session, admin) -> None:
    """E504: it could list its owner's keys and delete them."""
    own, raw = await _key(db_session, admin, "program")
    other, _ = await _key(db_session, admin, "monitoring")
    async with client_from(fresh_address()) as client:
        client.headers["X-API-Key"] = raw
        listed = await client.get("/api/v1/api-keys/")
        refused = await client.delete(f"/api/v1/api-keys/{other.id}")
        ended = await client.delete(f"/api/v1/api-keys/{own.id}")
        after = await client.get("/api/v1/api-keys/")
    assert [row["name"] for row in listed.json()] == ["program"]
    assert (refused.status_code, ended.status_code, after.status_code) == (404, 204, 401)
    names = await db_session.scalars(select(APIKey.name).where(APIKey.user_id == admin.id))
    assert list(names) == ["monitoring"]


async def test_a_person_still_manages_every_key(db_session, admin) -> None:
    """E504 and E497: a signed-in session is not limited, and both changes are recorded."""
    old, _ = await _key(db_session, admin, "old")
    async with signed_in(admin) as client:
        made = await client.post("/api/v1/api-keys/", json={"name": "new", "scopes": []})
        listed = await client.get("/api/v1/api-keys/")
        ended = await client.delete(f"/api/v1/api-keys/{old.id}")
    assert (made.status_code, ended.status_code) == (201, 204), made.text
    assert {row["name"] for row in listed.json()} == {"old", "new"}

    rows = await _records(db_session, admin, "api_key.")
    assert [(r.action, r.resource_name, r.actor_id) for r in rows] == [
        ("api_key.create", "new", str(admin.id)),
        ("api_key.delete", "old", str(admin.id)),
    ]
    assert rows[0].resource_id == made.json()["id"]
    assert made.json()["key"] not in _text(rows)


@pytest.mark.parametrize("scopes", [[], [*DEFAULT_ROLE_PERMISSIONS["viewer"], "user:create"]])
async def test_an_api_key_makes_no_account(db_session, admin, scopes: list[str]) -> None:
    """E504, for accounts: the key chose the password, and so kept a login of its own."""
    _, raw = await _key(db_session, admin, "program", scopes)
    body = {
        "email": f"left-behind-{uuid4().hex[:8]}@example.com",
        "username": f"left-behind-{uuid4().hex[:8]}",
        "full_name": "Left Behind",
        "password": "Left-Behind-Passw0rd!x",
        "role": "viewer",
        "organization_id": str(admin.organization_id),
    }
    async with client_from(fresh_address()) as client:
        answer = await client.post("/api/v1/users/", headers={"X-API-Key": raw}, json=body)
    assert answer.status_code == 403, answer.text
    assert "Sign in to create a user; an API key cannot create one" in answer.text
    assert await db_session.scalar(select(User.id).where(User.email == body["email"])) is None

    async with signed_in(admin) as client:
        made = await client.post("/api/v1/users/", json=body)
    assert made.status_code == 201, made.text


@pytest.mark.parametrize("scopes", [[], ["agent:create"]])
async def test_an_api_key_registers_no_agent(
    db_session, admin, scopes: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E504, for agents: the answer holds a key for the agent that never expires."""

    async def _identity() -> Any:
        return SimpleNamespace(public_key_sha256="0" * 64)

    async def _pinned(*_args: Any, **_kwargs: Any) -> None:
        return None

    identity = "app.services.agent_signing_identity."
    monkeypatch.setattr(identity + "read_trusted_signing_identity", _identity)
    monkeypatch.setattr(identity + "persist_enrollment_pin", _pinned)
    _, raw = await _key(db_session, admin, "program", scopes)
    site = await _site(db_session, admin)
    of_the_site = select(RemoteAgent.name).where(RemoteAgent.site_id == site.id)
    url, body = "/api/v1/agents/register", {"name": "Branch agent", "site_id": str(site.id)}

    async with client_from(fresh_address()) as client:
        answer = await client.post(url, headers={"X-API-Key": raw}, json=body)
    assert answer.status_code == 403, answer.text
    assert "Sign in to register an agent; an API key cannot register one" in answer.text
    assert list(await db_session.scalars(of_the_site)) == []

    async with signed_in(admin) as client:
        made = await client.post(url, json=body)
    assert made.status_code == 200, made.text
    assert list(await db_session.scalars(of_the_site)) == ["Branch agent"]


async def test_a_credentials_life_is_recorded_without_its_secret(db_session, admin) -> None:
    """E497."""
    async with signed_in(admin) as client:
        made = await client.post(
            "/api/v1/credentials/",
            json={"name": "Switches", "username": "root", "password": SECRET},
        )
        assert made.status_code == 201, made.text
        url = f"/api/v1/credentials/{made.json()['id']}"
        changed = await client.put(url, json={"name": "Core switches", "password": SECRET + "2"})
        ended = await client.delete(url)
    assert (changed.status_code, ended.status_code) == (200, 200), changed.text

    rows = await _records(db_session, admin, "credential.")
    assert [(r.action, r.resource_name) for r in rows] == [
        ("credential.create", "Switches"),
        ("credential.update", "Core switches"),
        ("credential.delete", "Core switches"),
    ]
    assert rows[1].changes == {"changed": ["name", "password"]}
    assert SECRET not in _text(rows)


async def test_a_credential_test_is_recorded_with_its_target(
    db_session, admin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E497: a test sends the stored login to the address the caller names."""
    monkeypatch.setattr("app.api.v1.endpoints.credentials.build_async_client", _refusing(None))
    credential = Credential(
        id=uuid4(),
        organization_id=admin.organization_id,
        name="Switches",
        credential_type="basic_auth",
        scope="global",
    )
    db_session.add(credential)
    await db_session.flush()
    async with signed_in(admin) as client:
        answer = await client.post(
            f"/api/v1/credentials/{credential.id}/test", json={"target_ip": "10.77.0.9"}
        )
    assert answer.json()["message"] == "Test failed (no response from target)"
    (row,) = await _records(db_session, admin, "credential.test")
    assert row.changes == {"target": "10.77.0.9", "result": "failed"}


def _refusing(cause: Exception | None) -> Any:
    import httpx

    class Client:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> Client:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        def stream(self, *_args: Any, **_kwargs: Any) -> Any:
            raise httpx.ConnectError("no connection") from cause

    return Client


async def test_a_refused_certificate_is_named(
    db_session, admin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E495: an untrusted certificate read "no response from target"."""
    import ssl

    cause = ssl.SSLCertVerificationError(1, "certificate verify failed")
    cause.verify_code = 18
    monkeypatch.setattr("app.api.v1.endpoints.credentials.build_async_client", _refusing(cause))
    credential = Credential(
        id=uuid4(),
        organization_id=admin.organization_id,
        name="Switches",
        credential_type="basic_auth",
        scope="global",
    )
    db_session.add(credential)
    await db_session.flush()
    async with signed_in(admin) as client:
        answer = await client.post(
            f"/api/v1/credentials/{credential.id}/test", json={"target_ip": "10.77.0.9"}
        )
    assert answer.status_code == 200
    assert answer.json()["message"] == (
        "Test failed. The TLS certificate was not accepted (it is self-signed)."
    )


async def test_a_controllers_life_is_recorded_without_its_password(db_session, admin) -> None:
    """E497."""
    site = await _site(db_session, admin)
    async with signed_in(admin) as client:
        made = await client.post(
            "/api/v1/controllers/",
            json={
                "site_id": str(site.id),
                "name": "Lab",
                "controller_type": "opnsense",
                "host": "10.77.0.5",
                "port": 443,
                "username": "key",
                "password": SECRET,
            },
        )
        assert made.status_code == 201, made.text
        url = f"/api/v1/controllers/{made.json()['id']}"
        changed = await client.patch(url, json={"name": "Edge", "password": SECRET + "2"})
        ended = await client.delete(url)
    assert (changed.status_code, ended.status_code) == (200, 204), changed.text

    rows = await _records(db_session, admin, "controller.")
    assert [(r.action, r.resource_name) for r in rows] == [
        ("controller.create", "Lab"),
        ("controller.update", "Edge"),
        ("controller.delete", "Edge"),
    ]
    assert rows[1].changes == {"changed": ["name", "password"]}
    assert SECRET not in _text(rows)


async def test_a_change_of_a_users_sites_is_recorded(db_session, admin) -> None:
    """E497: who gave whom which site, and what the user had before."""
    from app.models.core import Organization

    org = await db_session.get(Organization, admin.organization_id)
    member = await account(db_session, org, "operator")
    first, second = await _site(db_session, admin), await _site(db_session, admin, "Depot")
    base = f"/api/v1/organizations/{org.id}/site-access"
    async with signed_in(admin) as client:
        granted = await client.post(
            base,
            json={"user_id": str(member.id), "site_id": str(first.id), "access_level": "read"},
        )
        replaced = await client.put(
            base + "/bulk",
            json={
                "user_id": str(member.id),
                "site_ids": [str(second.id)],
                "access_level": "write",
            },
        )
        assert replaced.status_code == 200, replaced.text
        # The last grant: without it the user can use every site, which has to be said.
        revoked = await client.delete(
            f"{base}/{replaced.json()[0]['id']}", params={"all_sites": True}
        )
    assert (granted.status_code, revoked.status_code) == (201, 204), granted.text

    rows = await _records(db_session, admin, "user.site_access")
    assert {(row.resource_id, row.resource_name) for row in rows} == {
        (str(member.id), member.email)
    }
    assert [row.changes["sites"] for row in rows] == [
        {"old": {}, "new": {str(first.id): "read"}},
        {"old": {str(first.id): "read"}, "new": {str(second.id): "write"}},
        {"old": {str(second.id): "write"}, "new": {}},
    ]
