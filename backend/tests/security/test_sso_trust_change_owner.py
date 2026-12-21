# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Who may change what an SSO provider trusts (S8).

A sign-in through a provider is matched to its account by the provider and the subject
and keeps the account's role. An organization administrator who changed the issuer or
client of a provider a super administrator signs in with could answer as that subject
from an identity provider they run. A change beyond the provider's presentation now
needs a caller above every account bound to it. Real HTTP and PostgreSQL.
"""

from uuid import UUID, uuid4

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token
from app.main import app
from app.models.core import User
from app.models.sso import SSOProvider
from tests.services.test_backup_vault_security_roundtrip import source_fixture
from tests.services.test_backup_vault_security_roundtrip import vault_db as vault_db

ISSUER = "https://owned-trust.example.invalid"


async def _provider_with_bound_account(vault_db, tmp_path, monkeypatch, bound_role):
    f = await source_fixture(vault_db, tmp_path, monkeypatch)
    f.user.role = "org_admin"
    headers = {
        "Authorization": "Bearer "
        + create_access_token(subject=str(f.user.id), token_version=f.user.token_version)
    }
    await f.db.commit()
    peer = uuid4().int
    transport = httpx.ASGITransport(
        app=app,
        raise_app_exceptions=False,
        client=(f"198.19.{(peer >> 8) & 255}.{peer & 255}", 45127),
    )
    client = httpx.AsyncClient(transport=transport, base_url="http://test", headers=headers)
    made = await client.post(
        "/api/v1/auth/sso/providers",
        json={
            "name": "Office sign-in",
            "slug": uuid4().hex,
            "organization_id": str(f.org.id),
            "protocol": "oidc",
            "status": "active",
            "oidc_issuer": ISSUER,
            "oidc_client_id": "owned-client",
            "jit_provisioning": False,
            "default_role": "viewer",
        },
    )
    assert made.status_code == 201, made.text
    provider_id = UUID(made.json()["id"])
    tag = uuid4().hex[:10]
    f.db.add(
        User(
            id=uuid4(),
            email=f"bound-{tag}@example.com",
            username=f"bound-{tag}",
            hashed_password="x",
            role=bound_role,
            is_active=True,
            organization_id=f.org.id,
            auth_provider="oidc",
            sso_provider_id=provider_id,
            external_id=f"subject-{tag}",
        )
    )
    await f.db.commit()
    return f, client, provider_id


async def _issuer(f, provider_id):
    async with AsyncSession(f.db.bind) as observer:
        return await observer.scalar(
            select(SSOProvider.oidc_issuer).where(SSOProvider.id == provider_id)
        )


async def test_an_org_admin_cannot_repoint_a_provider_a_super_admin_signs_in_with(
    vault_db, tmp_path, monkeypatch
):
    f, client, provider_id = await _provider_with_bound_account(
        vault_db, tmp_path, monkeypatch, "super_admin"
    )
    try:
        moved = await client.patch(
            f"/api/v1/auth/sso/providers/{provider_id}",
            json={"oidc_issuer": "https://attacker.example.invalid"},
        )
        client_changed = await client.patch(
            f"/api/v1/auth/sso/providers/{provider_id}", json={"oidc_client_id": "other"}
        )
        renamed = await client.patch(
            f"/api/v1/auth/sso/providers/{provider_id}", json={"name": "Office SSO"}
        )
    finally:
        await client.aclose()
    assert moved.status_code == 403, moved.text
    assert "at or above your role" in moved.text
    assert client_changed.status_code == 403
    assert renamed.status_code == 200, renamed.text
    assert await _issuer(f, provider_id) == ISSUER


async def test_a_peer_bound_to_it_blocks_it_too(vault_db, tmp_path, monkeypatch):
    f, client, provider_id = await _provider_with_bound_account(
        vault_db, tmp_path, monkeypatch, "org_admin"
    )
    try:
        moved = await client.patch(
            f"/api/v1/auth/sso/providers/{provider_id}",
            json={"oidc_issuer": "https://attacker.example.invalid"},
        )
    finally:
        await client.aclose()
    assert moved.status_code == 403
    assert await _issuer(f, provider_id) == ISSUER


async def test_with_only_lower_accounts_bound_the_org_admin_may_change_it(
    vault_db, tmp_path, monkeypatch
):
    f, client, provider_id = await _provider_with_bound_account(
        vault_db, tmp_path, monkeypatch, "viewer"
    )
    try:
        moved = await client.patch(
            f"/api/v1/auth/sso/providers/{provider_id}",
            json={"oidc_issuer": "https://new-idp.example.invalid"},
        )
    finally:
        await client.aclose()
    assert moved.status_code == 200, moved.text
    assert await _issuer(f, provider_id) == "https://new-idp.example.invalid"
