# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A name that is taken does not end in an error 500 or a refused person (E291, E292)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import update

from app.models.core import User
from app.models.sso import SSOProvider
from app.schemas.sso import SSOProviderCreate
from app.services.sso import SSOService
from tests.account_helpers import account, organization, signed_in, use_session


@pytest.fixture
async def org(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    return await organization(db_session)


def _body(slug: str, org_id: Any) -> dict[str, Any]:
    return {
        "name": "Company sign-in",
        "slug": slug,
        "organization_id": str(org_id),
        "protocol": "oidc",
        "status": "active",
        "oidc_issuer": "https://names-taken.example.invalid",
        "oidc_client_id": "client",
        "jit_provisioning": True,
        "default_role": "viewer",
    }


@pytest.mark.parametrize("deleted_by", ["this version", "an earlier version"])
async def test_the_short_name_of_a_deleted_provider_is_free(
    db_session, org, deleted_by: str
) -> None:
    """E291: the unique index covers deleted providers, so setting the provider up anew
    under its old short name (it is in the callback address) was an error 500."""
    admin = await account(db_session, org, "org_admin")
    slug = "s" * 80 + uuid4().hex[:20]  # the longest a short name may be
    async with signed_in(admin) as client:
        first = await client.post("/api/v1/auth/sso/providers", json=_body(slug, org.id))
        assert first.status_code == 201, first.text
        if deleted_by == "this version":
            gone = await client.delete(f"/api/v1/auth/sso/providers/{first.json()['id']}")
            assert gone.status_code < 300, gone.text
        else:
            await db_session.execute(
                update(SSOProvider)
                .where(SSOProvider.slug == slug)
                .values(deleted_at=datetime.now(UTC))
            )
        again = await client.post("/api/v1/auth/sso/providers", json=_body(slug, org.id))
    assert again.status_code == 201, again.text
    assert again.json()["slug"] == slug
    assert again.json()["id"] != first.json()["id"]


async def test_the_short_name_of_a_live_provider_is_refused(db_session, org) -> None:
    """E291: an answer the operator can act on, not an error 500."""
    admin = await account(db_session, org, "org_admin")
    slug = uuid4().hex
    async with signed_in(admin) as client:
        first = await client.post("/api/v1/auth/sso/providers", json=_body(slug, org.id))
        second = await client.post("/api/v1/auth/sso/providers", json=_body(slug, org.id))
        listed = await client.get("/api/v1/auth/sso/providers")
    assert first.status_code == 201, first.text
    assert second.status_code == 409, second.text
    assert "short name" in second.text
    assert listed.status_code == 200, "the refused request leaves the session usable"


@pytest.mark.parametrize("taken_by", ["username", "email"])
async def test_a_person_whose_username_is_taken_gets_an_account(
    db_session, org, taken_by: str
) -> None:
    """E292: j.smith of a second company was refused for good, as "already exists"."""
    name = f"j.smith.{uuid4().hex[:8]}"
    if taken_by == "email":
        name += "@example.com"
        await account(db_session, org, email=name.capitalize())
    else:
        await account(db_session, org, username=name)
    service = SSOService(db_session)
    body = SSOProviderCreate(**_body(uuid4().hex, org.id))
    provider = await service.create_provider(body)
    subject = uuid4().hex

    async def signs_in(email: str) -> User:
        return await service._provision_or_update_user(
            provider,
            {"email": email, "username": name, "full_name": "J. Smith"},
            {"sub": subject, "iss": body.oidc_issuer},
            verified_provider_state=service._provider_security_state(provider),
        )

    email = f"{uuid4().hex[:10]}@other.example.com"
    created = await signs_in(email.capitalize())

    assert re.fullmatch(re.escape(name) + r"_[0-9a-f]{6}", created.username)
    assert created.email == email, "stored in lower case (E287)"
    assert (await signs_in(email)).id == created.id, "the next sign-in is the same account"
