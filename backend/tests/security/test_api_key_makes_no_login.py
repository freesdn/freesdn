# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An API key makes no login that outlives it (E1314, E1315, E1323).

A key without scopes could set up a sign-in provider, or point one at another server, and
sign in as an administrator from there; it could switch a disabled account on; and it could
restore a full backup with its accounts. Each is a login that stays when the key is revoked
or expires. Creating an account or another key asked for a signed-in session already (E504).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import backups
from app.schemas.backup import RestoreRequest
from app.services.sso import PRESENTATION_COLUMNS
from tests.account_helpers import account, organization, use_session
from tests.security.test_sso_provider_mfa_trust_types import (
    actor_headers,
    provider_body,
    transport,
)
from tests.services.test_backup_vault_security_roundtrip import source_fixture
from tests.services.test_backup_vault_security_roundtrip import vault_db as vault_db

_PROVIDERS = "/api/v1/auth/sso/providers"


async def test_a_key_sets_up_no_sign_in_provider(vault_db, tmp_path, monkeypatch) -> None:
    f = await source_fixture(vault_db, tmp_path, monkeypatch)
    session, key = await actor_headers(f, "jwt"), await actor_headers(f, "api_key")
    body = provider_body(f, uuid4().hex, {})
    async with httpx.AsyncClient(transport=transport(), base_url="http://test") as client:
        refused = await client.post(_PROVIDERS, headers=key, json=body)
        made = await client.post(_PROVIDERS, headers=session, json=body)

    assert refused.status_code == 403 and "an API key cannot do it" in refused.text, refused.text
    assert made.status_code == 201, made.text


@pytest.mark.parametrize(
    "change",
    [
        {"oidc_issuer": "https://elsewhere.example.invalid"},
        {"default_role": "org_admin"},
        {"jit_provisioning": True},
        {"status": "active"},
        {"name": "Shown", "role_mapping": {"org_admin": "everyone"}},
    ],
    ids=lambda change: next(reversed(change)),
)
async def test_a_key_does_not_change_how_a_provider_signs_accounts_in(
    vault_db, tmp_path, monkeypatch, change: dict[str, Any]
) -> None:
    f = await source_fixture(vault_db, tmp_path, monkeypatch)
    session, key = await actor_headers(f, "jwt"), await actor_headers(f, "api_key")
    assert not set(change) <= PRESENTATION_COLUMNS
    async with httpx.AsyncClient(transport=transport(), base_url="http://test") as client:
        made = await client.post(
            _PROVIDERS, headers=session, json=provider_body(f, uuid4().hex, {})
        )
        path = f"{_PROVIDERS}/{made.json()['id']}"
        refused = await client.patch(path, headers=key, json=change)
        shown = await client.patch(path, headers=key, json={"name": "Our staff"})
        after = (await client.get(path, headers=session)).json()

    assert refused.status_code == 403, refused.text
    assert shown.status_code == 200 and after["name"] == "Our staff"
    assert {k: after[k] for k in made.json() if k not in ("name", "updated_at", "updated_by")} == {
        k: v for k, v in made.json().items() if k not in ("name", "updated_at", "updated_by")
    }


async def test_a_key_switches_no_account_on(vault_db, tmp_path, monkeypatch) -> None:
    """Switching one off stays possible: that takes a login away."""
    f = await source_fixture(vault_db, tmp_path, monkeypatch)
    session, key = await actor_headers(f, "jwt"), await actor_headers(f, "api_key")
    colleague = await account(f.db, f.org, "viewer")
    f.db.info["owned_user_ids"].append(colleague.id)
    await f.db.commit()
    path = f"/api/v1/users/{colleague.id}"
    async with httpx.AsyncClient(transport=transport(), base_url="http://test") as client:
        off = await client.patch(path, headers=key, json={"is_active": False})
        on = await client.patch(path, headers=key, json={"is_active": True})
        still_off = await client.get(path, headers=session)
        by_hand = await client.patch(path, headers=session, json={"is_active": True})

    assert off.status_code == 200, off.text
    assert on.status_code == 403 and "not an API key" in on.text, on.text
    assert still_off.json()["is_active"] is False
    assert by_hand.status_code == 200 and by_hand.json()["is_active"] is True, by_hand.text


@pytest.mark.parametrize(
    ("vault", "users", "dry_run", "method", "refused"),
    [
        (True, False, False, "api_key", True),
        (False, True, False, "api_key", True),
        (False, False, False, "api_key", False),
        (True, False, True, "api_key", False),
        (True, False, False, "session", False),
    ],
    ids=["full backup", "with its users", "without accounts", "a preview", "signed in"],
)
async def test_a_key_restores_no_accounts(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    vault: bool,
    users: bool,
    dry_run: bool,
    method: str,
    refused: bool,
) -> None:
    use_session(db_session, monkeypatch)
    admin = await account(db_session, await organization(db_session), "super_admin")
    caller = SimpleNamespace(
        id=admin.id,
        organization_id=admin.organization_id,
        role="super_admin",
        is_superuser=True,
        is_scoped=False,
        token_claims={"auth_method": method},
    )
    backup = SimpleNamespace(
        id=uuid4(), site_id=None, include_secrets=vault, name="nightly"
    )
    service = SimpleNamespace(
        get_backup_for_organization=AsyncMock(return_value=backup),
        restore_from_backup=AsyncMock(return_value="job"),
    )
    monkeypatch.setattr(backups, "BackupService", lambda _session: service)
    request = RestoreRequest(backup_id=uuid4(), restore_users=users, dry_run=dry_run)

    if refused:
        with pytest.raises(HTTPException) as answer:
            await backups.restore_backup(request, db_session, caller)
        assert answer.value.status_code == 403
    else:
        assert await backups.restore_backup(request, db_session, caller) == "job"
    assert service.restore_from_backup.await_count == (0 if refused else 1)
