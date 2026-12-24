# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A name that is taken, or that nobody may have, does not end in an error 500 or a refused
person (E291, E292, E1016)."""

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
from app.services.sso import SSOAuthError, SSOService
from tests.account_helpers import PASSWORD, account, organization, signed_in, use_session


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


async def _first_sign_in(db_session, org: Any, *, email: str, username: str) -> User:
    service = SSOService(db_session)
    body = SSOProviderCreate(**_body(uuid4().hex, org.id))
    provider = await service.create_provider(body)
    return await service._provision_or_update_user(
        provider,
        {"email": email, "username": username, "full_name": "J. Smith"},
        {"sub": uuid4().hex, "iss": body.oidc_issuer},
        verified_provider_state=service._provider_security_state(provider),
    )


@pytest.mark.parametrize("known", [True, False], ids=["has an account", "has none yet"])
async def test_a_directory_gives_nobody_another_address_as_their_username(
    db_session, org, known: bool
) -> None:
    """E1016: a user principal name is often no mailbox of the person, and may be somebody
    else's. That somebody could get no account ("already registered")."""
    name = f"j.smith.{uuid4().hex[:8]}"
    address = f"{name}@example.com"
    if known:
        await account(db_session, org, email=address.capitalize())
    created = await _first_sign_in(
        db_session, org, email=f"{uuid4().hex[:10]}@other.example.com", username=address
    )
    assert created.username == name

    admin = await account(db_session, org, "org_admin")
    async with signed_in(admin) as client:
        owner = await client.post(
            "/api/v1/users/",
            json={
                "email": address,
                "username": f"owner-{uuid4().hex[:8]}",
                "password": PASSWORD,
                "role": "viewer",
                "organization_id": str(org.id),
            },
        )
    assert owner.status_code == (409 if known else 201), owner.text


async def test_the_own_address_stays_the_username(db_session, org) -> None:
    """E1016: in the directory's capitals. When somebody has it as their username from
    before the rule, the free name is no address either."""
    names = [f"j.smith.{uuid4().hex[:8]}" for _ in range(2)]
    own, taken = [f"{name}@Example.com" for name in names]
    await account(db_session, org, username=taken)
    first = await _first_sign_in(db_session, org, email=own, username=own)
    second = await _first_sign_in(db_session, org, email=taken, username=taken)
    assert (first.username, first.email) == (own, own.lower())
    assert re.fullmatch(re.escape(names[1]) + r"_[0-9a-f]{6}", second.username)
    assert second.email == taken.lower()


@pytest.mark.parametrize("name", ["@jo", "jo", "jo@corp.example.net"])
async def test_every_name_of_a_directory_ends_in_one_the_pages_take(
    db_session, org, name: str
) -> None:
    """E1016: a username has three characters or more. With a shorter one the list of
    users ended in an error, for every administrator."""
    part = uuid4().hex[:10]
    created = await _first_sign_in(
        db_session, org, email=f"{part}@other.example.com", username=name
    )
    expected = re.escape(part) if name == "@jo" else r"jo_[0-9a-f]{6}"
    assert re.fullmatch(expected, created.username)
    admin = await account(db_session, org, "org_admin")
    async with signed_in(admin) as client:
        listed = await client.get("/api/v1/users/")
    assert listed.status_code == 200, listed.text
    assert created.username in [row["username"] for row in listed.json()["items"]]


async def test_a_person_whose_username_is_taken_gets_an_account(db_session, org) -> None:
    """E292: j.smith of a second company was refused for good, as "already exists"."""
    name = f"j.smith.{uuid4().hex[:8]}"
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


async def test_an_address_of_the_directory_gets_an_account(db_session, org) -> None:
    """E1082: ``jo@corp.local`` is no address mail from outside can reach, and the usual kind
    in a directory. The first sign-in was refused as an invalid email."""
    name = f"jo.{uuid4().hex[:8]}"
    email = f"{name}@Corp.local"
    created = await _first_sign_in(db_session, org, email=email, username=name)
    assert (created.username, created.email) == (name, email.lower())


@pytest.mark.parametrize("email", ["jo", "jo@", "jo smith@corp.local", "jo@corp..local"])
async def test_what_is_no_address_is_still_refused(db_session, org, email: str) -> None:
    with pytest.raises(SSOAuthError, match="Invalid email claim"):
        await _first_sign_in(db_session, org, email=email, username=uuid4().hex)


@pytest.mark.parametrize("given", ["J" * 256, ["J.", "Smith"]], ids=["too long", "a list"])
async def test_a_name_that_does_not_fit_leaves_the_stored_one(db_session, org, given: Any) -> None:
    """E1082: after the first sign-in the directory's name was written unchecked, and the
    database refused it: a server error at every sign-in until the directory was changed."""
    service = SSOService(db_session)
    body = SSOProviderCreate(**_body(uuid4().hex, org.id))
    provider = await service.create_provider(body)
    subject, email = uuid4().hex, f"{uuid4().hex[:10]}@other.example.com"

    async def signs_in(full_name: Any) -> User:
        return await service._provision_or_update_user(
            provider,
            {"email": email, "username": email, "full_name": full_name},
            {"sub": subject, "iss": body.oidc_issuer},
            verified_provider_state=service._provider_security_state(provider),
        )

    user = await signs_in("Jo Smith")
    assert (await signs_in(given)).id == user.id
    assert user.full_name == "Jo Smith"
    assert (await signs_in("Jo Smit")).full_name == "Jo Smit"
