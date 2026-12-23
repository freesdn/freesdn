# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Accounts as administrators and their owners use them, over the real routes.

E287 (email without case), E288 (saving the edit dialog), E289 and E294 (site access),
E298 (the session list after a password or MFA change), E301 (the log's advice on a reset
link) and E302 (self-registration).
"""

from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pyotp
import pytest
from sqlalchemy import Engine, delete, event, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import auth as auth_routes
from app.core.config import settings
from app.core.security import get_password_hash
from app.db.session import create_test_engine
from app.models.core import Organization, Site, User, UserSession, UserSiteAccess
from app.models.notification import InAppNotification
from app.models.security_audit import FailedLoginRecord, SecurityEventRecord
from app.services.security_audit import PersistentSecurityAuditService as Svc
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    organization,
    sign_in,
    signed_in,
    use_session,
)


@pytest.fixture
async def org(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    return await organization(db_session)


# --- E287 -------------------------------------------------------------------------


async def test_an_email_is_accepted_in_any_case(db_session, org) -> None:
    """E287: an address an administrator typed as Jane.Doe@... was the only spelling
    that signed in, and jane.doe@... was a wrong password."""
    tag = uuid4().hex[:10]
    stored = f"Jane.{tag}@Example.com"
    await account(db_session, org, email=stored)
    for typed in (stored, stored.lower(), stored.upper()):
        assert (await sign_in(fresh_address(), typed)).status_code == 200, typed


async def test_two_accounts_that_differ_only_in_case_both_keep_working(db_session, org) -> None:
    tag = uuid4().hex[:10]
    for name in (f"Ann.{tag}@example.com", f"ann.{tag}@example.com"):
        user = await account(db_session, org, email=name)
        client = client_from(fresh_address())
        answer = await client.post(
            "/api/v1/auth/token", data={"username": name, "password": PASSWORD}
        )
        me = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer " + answer.json()["access_token"]},
        )
        await client.aclose()
        assert me.json()["id"] == str(user.id)


async def test_a_second_account_with_the_same_email_in_another_case_is_refused(
    db_session, org
) -> None:
    admin = await account(db_session, org, "org_admin")
    tag = uuid4().hex[:10]

    def body(email: str) -> dict[str, Any]:
        return {
            "email": email,
            "username": "u" + uuid4().hex[:10],
            "password": PASSWORD,
            "role": "viewer",
            "organization_id": str(org.id),
        }

    async with signed_in(admin) as client:
        first = await client.post("/api/v1/users/", json=body(f"New.{tag}@Example.com"))
        second = await client.post("/api/v1/users/", json=body(f"new.{tag}@example.com"))

    assert first.status_code == 201, first.text
    assert first.json()["email"] == f"new.{tag}@example.com", "stored in lower case"
    assert second.status_code == 409, second.text


# --- E288 -------------------------------------------------------------------------


async def test_an_administrator_can_correct_their_own_name(db_session, org) -> None:
    """E288: the dialog sends the unchanged role along, and that was a refused change."""
    admin = await account(db_session, org, "org_admin")
    async with signed_in(admin) as client:
        saved = await client.patch(
            f"/api/v1/users/{admin.id}",
            json={"full_name": "Right Name", "role": "org_admin", "is_active": True},
        )
        assert saved.status_code == 200, saved.text
        assert (await client.get("/api/v1/auth/me")).json()["full_name"] == "Right Name"


@pytest.mark.parametrize(
    ("change", "signed_out"),
    [({}, False), ({"role": "viewer"}, True), ({"is_active": False}, True)],
)
async def test_only_a_real_change_signs_the_user_out(
    db_session, org, change: dict[str, Any], signed_out: bool
) -> None:
    """E288: correcting a user's name signed them out on every device."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    async with signed_in(admin) as client, signed_in(user) as theirs:
        saved = await client.patch(
            f"/api/v1/users/{user.id}",
            json={"full_name": "New Name", "role": "operator", "is_active": True, **change},
        )
        assert saved.status_code == 200, saved.text
        still_in = (await theirs.get("/api/v1/auth/me")).status_code == 200
    assert still_in is not signed_out


async def test_nobody_gives_a_role_as_high_as_their_own(db_session, org) -> None:
    """The rule E288 relaxes for an unchanged role still holds for a changed one."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    async with signed_in(admin) as client:
        for role in ("org_admin", "super_admin"):
            answer = await client.patch(f"/api/v1/users/{user.id}", json={"role": role})
            assert answer.status_code == 403, role


# --- the user's own site access ----------------------------------------------------


async def test_a_user_is_told_what_it_may_do_at_each_site(db_session, org) -> None:
    """The pages offered changes at a site that the user may only read, and each of them
    was refused."""
    user = await account(db_session, org, "operator")
    unlimited = await account(db_session, org, "operator")
    admin = await account(db_session, org, "org_admin")
    told = {}
    for level in ("read", "write", "admin", None):
        site = await _site(db_session, org)
        db_session.add(UserSiteAccess(user_id=user.id, site_id=site.id, access_level=level))
        told[str(site.id)] = level or "admin"  # Without a level the role alone decides
    db_session.add(UserSiteAccess(user_id=admin.id, site_id=site.id, access_level="read"))
    await db_session.flush()

    for who, expected in ((user, told), (unlimited, None), (admin, None)):
        async with signed_in(who) as client:
            me = await client.get("/api/v1/auth/me")
            assert (me.status_code, me.json()["site_access"]) == (200, expected), me.text
            saved = await client.patch("/api/v1/auth/me", json={"full_name": "A Name"})
            assert saved.status_code == 200, saved.text
            assert (saved.json()["full_name"], saved.json()["site_access"]) == ("A Name", expected)
    async with signed_in(admin) as client:
        others = (await client.get("/api/v1/users/")).json()["items"]
    assert others and not any("site_access" in row for row in others)


# --- E289, E294 -------------------------------------------------------------------


async def _site(db_session, org: Organization, **fields: Any) -> Site:
    site = Site(id=uuid4(), organization_id=org.id, name="Site", slug=uuid4().hex, **fields)
    db_session.add(site)
    await db_session.flush()
    return site


async def test_saving_the_sites_keeps_the_access_level_of_those_that_stay(db_session, org) -> None:
    """E289: the dialog sends sites only; a user with read access could write afterwards."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    stays, goes, new = [await _site(db_session, org) for _ in range(3)]
    for site in (stays, goes):
        db_session.add(UserSiteAccess(user_id=user.id, site_id=site.id, access_level="read"))
    await db_session.flush()

    async with signed_in(admin) as client:

        async def save(**body: Any) -> dict[str, str | None]:
            answer = await client.put(
                f"/api/v1/organizations/{org.id}/site-access/bulk",
                json={"user_id": str(user.id), "site_ids": [str(stays.id), str(new.id)], **body},
            )
            assert answer.status_code == 200, answer.text
            return {row["site_id"]: row["access_level"] for row in answer.json()}

        assert await save() == {str(stays.id): "read", str(new.id): None}
        # Named, a level is for all of them; null is the full access of the role.
        assert set((await save(access_level="write")).values()) == {"write"}
        assert set((await save(access_level=None)).values()) == {None}


async def test_access_to_a_deleted_site_is_not_listed(db_session, org) -> None:
    """E294: the dialog sent the deleted site back, and the save was refused for it."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    live = await _site(db_session, org)
    deleted = await _site(db_session, org, deleted_at=datetime.now(UTC))
    for site in (live, deleted):
        db_session.add(UserSiteAccess(user_id=user.id, site_id=site.id))
    await db_session.flush()
    base = f"/api/v1/organizations/{org.id}/site-access"

    async with signed_in(admin) as client:
        listed = (await client.get(base, params={"user_id": str(user.id)})).json()
        assert [row["site_id"] for row in listed] == [str(live.id)]
        saved = await client.put(
            f"{base}/bulk",
            json={"user_id": str(user.id), "site_ids": [row["site_id"] for row in listed]},
        )
    assert saved.status_code == 200, saved.text


async def _access(db_session, user: User) -> dict[Any, str | None]:
    rows = await db_session.execute(
        select(UserSiteAccess.site_id, UserSiteAccess.access_level).where(
            UserSiteAccess.user_id == user.id
        )
    )
    return {row.site_id: row.access_level for row in rows}


async def test_a_user_whose_only_site_was_deleted_stays_limited(db_session, org) -> None:
    """E294: a user whose only site was deleted can reach none. The dialog shows no site
    selected, and saving that removed the grant: the user could reach every site."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    live = await _site(db_session, org)
    deleted = await _site(db_session, org, deleted_at=datetime.now(UTC))
    db_session.add(UserSiteAccess(user_id=user.id, site_id=deleted.id, access_level="read"))
    await db_session.flush()
    path = f"/api/v1/organizations/{org.id}/site-access/bulk"

    async with signed_in(admin) as client:

        async def save(*sites: Site) -> Any:
            return await client.put(
                path, json={"user_id": str(user.id), "site_ids": [str(site.id) for site in sites]}
            )

        refused = await save()
        assert refused.status_code == 409, refused.text
        assert "could use every site" in refused.text
        assert await _access(db_session, user) == {deleted.id: "read"}

        # The first save that names a site takes the leftover along: it opened nothing.
        saved = await save(live)
        assert saved.status_code == 200, saved.text
        assert [row["site_id"] for row in saved.json()] == [str(live.id)]
        assert await _access(db_session, user) == {live.id: None}
        assert (await save()).status_code == 409


async def test_the_list_tells_a_user_without_a_site_from_one_with_all(db_session, org) -> None:
    """Both had an empty list, so the page showed "all sites" for a user who can use none."""
    admin = await account(db_session, org, "org_admin")
    unlimited, limited = [await account(db_session, org, "operator") for _ in range(2)]
    live = await _site(db_session, org)
    gone = await _site(db_session, org, deleted_at=datetime.now(UTC))
    db_session.add(UserSiteAccess(user_id=limited.id, site_id=gone.id))
    await db_session.flush()

    async with signed_in(admin) as client:

        async def listed(user: User, **params: Any) -> list[tuple[str, bool]]:
            answer = await client.get(
                f"/api/v1/organizations/{org.id}/site-access",
                params={"user_id": str(user.id), **params},
            )
            assert answer.status_code == 200, answer.text
            return [(row["site_id"], row["site_deleted"]) for row in answer.json()]

        assert await listed(limited) == await listed(unlimited) == []
        assert await listed(unlimited, include_deleted=True) == []
        assert await listed(limited, include_deleted=True) == [(str(gone.id), True)]
        db_session.add(UserSiteAccess(user_id=limited.id, site_id=live.id))
        await db_session.flush()
        assert await listed(limited) == [(str(live.id), False)]
        assert len(await listed(limited, include_deleted=True)) == 2


async def test_access_to_a_deleted_site_can_be_taken_away(db_session, org) -> None:
    """It answered 404, so nothing but opening every site removed such an entry."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    live = await _site(db_session, org)
    gone, also_gone = [await _site(db_session, org, deleted_at=datetime.now(UTC)) for _ in range(2)]
    grants = {
        site.id: UserSiteAccess(user_id=user.id, site_id=site.id)
        for site in (live, gone, also_gone)
    }
    db_session.add_all(grants.values())
    await db_session.flush()
    ids = {site: grant.id for site, grant in grants.items()}
    path = f"/api/v1/organizations/{org.id}/site-access"

    async with signed_in(admin) as client:
        for site in (gone, live):
            taken = await client.delete(f"{path}/{ids[site.id]}")
            assert taken.status_code == 204, taken.text
        assert await _access(db_session, user) == {also_gone.id: None}
        last = f"{path}/{ids[also_gone.id]}"
        assert (await client.delete(last)).status_code == 409, "it still limits the user"
        assert (await client.delete(last, params={"all_sites": True})).status_code == 204


async def test_an_administrators_sites_are_asked_about_too(db_session, org) -> None:
    """An entry is left over when a limited user becomes an administrator. It limits nobody
    now, and again as soon as the role is taken away. An empty selection removed it without a
    question, and the former administrator could use every site."""
    caller = await account(db_session, org, "super_admin")
    admin = await account(db_session, org, "org_admin")
    site = await _site(db_session, org)
    path = f"/api/v1/organizations/{org.id}/site-access"

    async def grant() -> UserSiteAccess:
        row = UserSiteAccess(user_id=admin.id, site_id=site.id)
        db_session.add(row)
        await db_session.flush()
        return row

    async with signed_in(caller) as client:
        await grant()
        nothing: dict[str, Any] = {"user_id": str(admin.id), "site_ids": []}
        asked = await client.put(f"{path}/bulk", json=nothing)
        assert asked.status_code == 409, asked.text
        assert "could use every site" in asked.json()["error"]["message"]
        assert await _access(db_session, admin) == {site.id: None}
        saved = await client.put(f"{path}/bulk", json={**nothing, "all_sites": True})
        assert saved.status_code == 200, saved.text
        assert await _access(db_session, admin) == {}

        last = f"{path}/{(await grant()).id}"
        assert (await client.delete(last)).status_code == 409
        assert (await client.delete(last, params={"all_sites": True})).status_code == 204


async def test_only_a_caller_who_says_so_opens_every_site(db_session, org) -> None:
    """E487: a user without a site can use all of them. "Clear" and Save in the dialog, or
    taking the last site away, gave a limited user the whole organization."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    one, two = [await _site(db_session, org) for _ in range(2)]
    gone = await _site(db_session, org, deleted_at=datetime.now(UTC))
    for site in (one, two):
        db_session.add(UserSiteAccess(user_id=user.id, site_id=site.id, access_level="read"))
    await db_session.flush()
    path = f"/api/v1/organizations/{org.id}/site-access"

    async with signed_in(admin) as client:

        async def save(**body: Any) -> Any:
            return await client.put(f"{path}/bulk", json={"user_id": str(user.id), **body})

        refused = await save(site_ids=[])
        assert refused.status_code == 409, refused.text
        assert "could use every site" in refused.json()["error"]["message"]
        assert await _access(db_session, user) == {one.id: "read", two.id: "read"}
        assert (await save(site_ids=[str(one.id)], all_sites=True)).status_code == 422

        # One after the other: the last one is refused, and goes when the caller says so.
        first, last = (await client.get(path, params={"user_id": str(user.id)})).json()
        assert (await client.delete(f"{path}/{first['id']}")).status_code == 204
        refused = await client.delete(f"{path}/{last['id']}")
        assert refused.status_code == 409, refused.text
        assert len(await _access(db_session, user)) == 1
        opened = await client.delete(f"{path}/{last['id']}", params={"all_sites": True})
        assert opened.status_code == 204, opened.text
        assert await _access(db_session, user) == {}

        # Nothing to lose: saving the empty dialog of an unlimited user stays a no-op.
        assert (await save(site_ids=[])).status_code == 200

        # Also the way back for a user whose only site was deleted.
        db_session.add(UserSiteAccess(user_id=user.id, site_id=gone.id))
        await db_session.flush()
        assert (await save(site_ids=[])).status_code == 409
        opened = await save(site_ids=[], all_sites=True)
        assert (opened.status_code, opened.json()) == (200, [])
        assert await _access(db_session, user) == {}


async def test_a_grant_on_a_deleted_site_still_limits_when_the_last_live_one_goes(
    db_session, org
) -> None:
    """The user can then use no site, which is what taking it away means."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "operator")
    live = await _site(db_session, org)
    gone = await _site(db_session, org, deleted_at=datetime.now(UTC))
    grants = [UserSiteAccess(user_id=user.id, site_id=site.id) for site in (live, gone)]
    db_session.add_all(grants)
    await db_session.flush()

    async with signed_in(admin) as client:
        taken = await client.delete(f"/api/v1/organizations/{org.id}/site-access/{grants[0].id}")

    assert taken.status_code == 204, taken.text
    assert await _access(db_session, user) == {gone.id: None}


# --- E298 -------------------------------------------------------------------------


async def test_the_answer_to_a_password_change_says_what_ended(db_session, org) -> None:
    """E486: it said the other sessions were revoked; this one was too, and the API keys."""
    user = await account(db_session, org)
    async with signed_in(user) as client:
        answer = await client.post(
            "/api/v1/auth/password",
            json={"current_password": PASSWORD, "new_password": "Another-Horse-7!"},
        )
        assert (await client.get("/api/v1/auth/me")).status_code == 401
    assert "this one included" in answer.json()["message"]
    assert "API keys are revoked" in answer.json()["message"]


@pytest.mark.parametrize("change", ["password", "reset", "mfa_on", "mfa_off"])
async def test_the_session_list_shows_no_session_a_change_has_ended(
    db_session, org, change: str
) -> None:
    """E298: the change signs out every device; the list went on showing them as active."""
    from app.api.v1.endpoints.auth import create_access_token

    user = await account(db_session, org, mfa_enabled=False)
    async with signed_in(user) as client, signed_in(user) as other:
        if change == "password":
            answer = await client.post(
                "/api/v1/auth/password",
                json={"current_password": PASSWORD, "new_password": "Another-Horse-7!"},
            )
        elif change == "reset":
            token = create_access_token(
                subject=str(user.id),
                token_version=user.token_version,
                extra_claims={"type": "password_reset"},
            )
            answer = await client.post(
                "/api/v1/auth/password/reset",
                json={"token": token, "new_password": "Another-Horse-7!"},
            )
        elif change == "mfa_on":
            setup = await client.post("/api/v1/auth/mfa/setup", json={"password": PASSWORD})
            assert setup.status_code == 200, setup.text
            code = pyotp.TOTP(setup.json()["secret"]).now()
            answer = await client.post("/api/v1/auth/mfa/enable", json={"code": code})
        else:
            user.mfa_enabled = True
            await db_session.flush()
            answer = await client.post("/api/v1/auth/mfa/disable", json={"password": PASSWORD})
        assert answer.status_code == 200, answer.text
        assert (await other.get("/api/v1/auth/me")).status_code == 401

    active = await db_session.scalar(
        select(func.count(UserSession.id)).where(
            UserSession.user_id == user.id, UserSession.revoked_at.is_(None)
        )
    )
    assert active == 0


# --- E301 -------------------------------------------------------------------------


async def test_the_log_gives_no_advice_that_cannot_be_followed(
    db_session, org, caplog: pytest.LogCaptureFixture
) -> None:
    """E301: it told the operator to have an administrator set the password, which no
    administrator can do; there is no such function."""
    user = await account(db_session, org)
    with caplog.at_level(logging.INFO, logger="app.api.v1.endpoints.auth"):
        async with client_from(fresh_address()) as client:
            answer = await client.post(
                "/api/v1/auth/password/reset-request", json={"email": user.email.upper()}
            )
    assert answer.status_code == 200
    said = " ".join(r.getMessage() for r in caplog.records if r.name.endswith("endpoints.auth"))
    assert "NO enabled email provider" in said
    assert "Configure an email notification provider" in said
    assert "administrator cannot set another user's password" in said
    assert "password is unchanged" in said


# --- E302 -------------------------------------------------------------------------


async def _registration(monkeypatch: pytest.MonkeyPatch, email: str) -> Any:
    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", True)
    async with client_from(fresh_address()) as client:
        return await client.post(
            "/api/v1/auth/register", json={"email": email, "password": PASSWORD}
        )


async def _register(monkeypatch: pytest.MonkeyPatch, email: str) -> int:
    return (await _registration(monkeypatch, email)).status_code


@pytest.mark.parametrize("organizations", [1, 2])
async def test_a_registered_account_joins_the_only_organization(
    db_session, org, monkeypatch: pytest.MonkeyPatch, organizations: int
) -> None:
    """E302: it joined none, so it signed in and saw nothing. With several it still joins
    none: which one is an administrator's decision."""
    await db_session.execute(
        update(Organization)
        .where(Organization.id != org.id, Organization.deleted_at.is_(None))
        .values(deleted_at=datetime.now(UTC))
    )
    if organizations == 2:
        await organization(db_session)
    email = f"new-{uuid4().hex[:10]}@example.com"

    assert await _register(monkeypatch, email) == 201

    user = await db_session.scalar(select(User).where(User.email == email))
    assert (user.organization_id, str(user.role)) == (
        org.id if organizations == 1 else None,
        "viewer",
    )


async def test_an_administrator_activates_a_registered_account(
    db_session, org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E302: a viewer without site grants reads every site, so whoever could reach the page
    registered and read them all, approved by nobody. Whoever was too impatient meanwhile
    finds no locked account: the lock their tries or somebody else's made ends with the
    activation."""
    await db_session.execute(
        update(Organization)
        .where(Organization.id != org.id, Organization.deleted_at.is_(None))
        .values(deleted_at=datetime.now(UTC))
    )
    admin = await account(db_session, org, "org_admin")
    email = f"new-{uuid4().hex[:10]}@example.com"
    assert await _register(monkeypatch, email) == 201

    waiting = [(await sign_in(fresh_address(), email)).status_code for _ in range(6)]
    assert waiting == [401] * 6
    guesses = [(await sign_in(fresh_address(), email, "a guess")).status_code for _ in range(6)]
    assert guesses == [401] * 6
    assert await db_session.scalar(select(User.locked_until).where(User.email == email))

    async with signed_in(admin) as client:
        listed = (await client.get("/api/v1/users/")).json()["items"]
        [row] = [row for row in listed if row["email"] == email]
        assert row["is_active"] is False
        activated = await client.patch(f"/api/v1/users/{row['id']}", json={"is_active": True})
        assert activated.status_code == 200, activated.text

    assert (await sign_in(fresh_address(), email)).status_code == 200


#: The command itself. What it writes to the log is not asked here.
_ENABLE = """
import sys
sys.path.insert(0, ".")
from scripts import manage
manage._audit_log = lambda *args, **kwargs: None
sys.argv = ["manage.py", "enable-user", "--email", sys.argv[1]]
manage.main()
"""


async def test_the_server_script_activates_an_account_without_its_lock() -> None:
    """As the page does. In a process of its own, so on rows that are committed."""
    engine = create_test_engine()
    try:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            org = await organization(db)
            user = await account(
                db,
                org,
                is_active=False,
                failed_login_attempts=5,
                locked_until=datetime.now(UTC) + timedelta(minutes=30),
            )
            await db.commit()
            try:
                ran = await asyncio.to_thread(
                    subprocess.run,
                    [sys.executable, "-c", _ENABLE, user.email],
                    cwd=Path(__file__).resolve().parents[2],
                    env=os.environ.copy(),
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
                await db.refresh(user)
            finally:
                await db.execute(delete(User).where(User.id == user.id))
                await db.execute(delete(Organization).where(Organization.id == org.id))
                await db.commit()
    finally:
        await engine.dispose()
    assert ran.returncode == 0 and "has been enabled" in ran.stdout, ran.stderr
    assert (user.is_active, user.failed_login_attempts, user.locked_until) == (True, 0, None)


async def _failures(db_session, address: str) -> int:
    return await db_session.scalar(
        select(func.count(FailedLoginRecord.id)).where(FailedLoginRecord.ip_address == address)
    )


async def _attempt(path: str, address: str, email: str, password: str) -> tuple[int, str]:
    async with client_from(address) as client:
        answer = await (
            client.post("/api/v1/auth/token", data={"username": email, "password": password})
            if path == "token"
            else client.post("/api/v1/auth/login", json={"login": email, "password": password})
        )
    return answer.status_code, answer.json()["error"]["message"]


async def _shut_out(db_session, org, why: str) -> User:
    """An account that may not sign in, whatever the password."""
    user = await account(db_session, org, is_active=why != "waiting")
    if why == "deactivated_organization":
        org.is_active = False
        await db_session.flush()
    return user


@pytest.mark.parametrize("path", ["login", "token"])
@pytest.mark.parametrize("why", ["waiting", "deactivated_organization"])
async def test_a_right_password_is_recorded_as_a_wrong_one(
    db_session, org, monkeypatch: pytest.MonkeyPatch, path: str, why: str
) -> None:
    """A right password of an account that may not sign in counted for nothing. So ten tries
    told it from a wrong one: only the wrong ones blocked the address and used up the name."""
    names: list[str] = []

    async def count(identifier: str) -> None:
        names.append(identifier)

    monkeypatch.setattr(auth_routes, "record_auth_user_failure", count)

    async def five(password: str) -> list[Any]:
        user = await _shut_out(db_session, org, why)
        address = fresh_address()
        names.clear()
        answers = [await _attempt(path, address, user.email, password) for _ in range(5)]
        recorded = await db_session.execute(
            select(FailedLoginRecord.reason, FailedLoginRecord.request_metadata).where(
                FailedLoginRecord.ip_address == address, FailedLoginRecord.username == user.email
            )
        )
        events = await db_session.execute(
            select(SecurityEventRecord.event_type, SecurityEventRecord.outcome)
            .where(SecurityEventRecord.ip_address == address)
            .order_by(SecurityEventRecord.event_type, SecurityEventRecord.outcome)
        )
        return [
            answers,
            [tuple(row) for row in recorded],
            [tuple(row) for row in events],
            await Svc.check_brute_force(db_session, address),
            [name == user.email for name in names],
            (user.failed_login_attempts, user.locked_until is not None),
        ]

    right, wrong = await five(PASSWORD), await five("a guess")

    assert right == wrong
    answers, recorded, events, (_, counted), limited, lock = right
    assert answers == [(401, auth_routes.WRONG_LOGIN)] * 5
    assert (len(recorded), len(events), counted, limited) == (5, 6, 5, [True] * 5)
    assert lock == (5, True)


@pytest.mark.parametrize("path", ["login", "token"])
@pytest.mark.parametrize("why", ["waiting", "deactivated_organization", None])
async def test_a_lock_does_not_tell_that_a_password_was_wrong(
    db_session, org, path: str, why: str | None
) -> None:
    """Six wrong passwords of an account that may not sign in gave 423, and an address nobody
    has never does. The lock is there all the same, and only an active account is told of
    it."""
    user = await _shut_out(db_session, org, why) if why else await account(db_session, org)
    refused = (401, auth_routes.WRONG_LOGIN)

    guesses = [await _attempt(path, fresh_address(), user.email, "a guess") for _ in range(5)]
    locked_until = user.locked_until
    address = fresh_address()
    later = [await _attempt(path, address, user.email, word) for word in ("a guess", PASSWORD)]

    assert guesses == [refused] * 5
    assert locked_until > datetime.now(UTC) + timedelta(minutes=29)
    assert user.locked_until == locked_until, "a lock is not made longer"
    if why:
        assert later == [refused] * 2
        assert await Svc.check_brute_force(db_session, address) == (False, 2)
    else:
        assert [status for status, _ in later] == [423] * 2


@pytest.mark.parametrize("path", ["login", "token"])
@pytest.mark.parametrize("why", ["waiting", "deactivated_organization"])
async def test_a_right_password_costs_the_same_writes(
    db_session, org, monkeypatch: pytest.MonkeyPatch, path: str, why: str
) -> None:
    """A right one was refused with one write less to each store, which the time told."""
    user = await _shut_out(db_session, org, why)
    writes: list[str] = []

    async def count(_identifier: str) -> None:
        writes.append("counter")

    def note(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        if statement.startswith(("INSERT", "UPDATE")):
            writes.append(" ".join(statement.split()[:3]))

    monkeypatch.setattr(auth_routes, "record_auth_user_failure", count)
    made = []
    event.listen(Engine, "before_cursor_execute", note)
    try:
        for password in ("a guess", PASSWORD):
            await _attempt(path, fresh_address(), user.email, password)
            made.append(writes.copy())
            writes.clear()
    finally:
        event.remove(Engine, "before_cursor_execute", note)

    wrong, right = made
    assert right == wrong
    assert len(wrong) == 4, wrong


@pytest.mark.parametrize("path", ["login", "token"])
@pytest.mark.parametrize(("active", "tries"), [(True, 5), (False, 7)])
async def test_registering_an_address_does_not_tell_whether_it_was_free(
    db_session, org, monkeypatch: pytest.MonkeyPatch, path: str, active: bool, tries: int
) -> None:
    """The right password of an account that waits for activation was answered with 403. So
    whoever registered somebody's address with a password of their own, and signed in with
    it, read from that or from the 401 whether the address had been free. An active account
    is told of its lock after five wrong passwords, with or without a registration."""
    owner = await account(
        db_session, org, is_active=active, hashed_password=get_password_hash("The-Owners-1st!")
    )
    said = []
    for email in (owner.email, f"new-{uuid4().hex[:10]}@example.com"):
        registered = await _registration(monkeypatch, email)
        answers: list[Any] = [(registered.status_code, registered.json())]
        for _ in range(tries):
            address = fresh_address()
            answers.append(await _attempt(path, address, email, PASSWORD))
            assert await _failures(db_session, address) == 1
        said.append(answers)

    taken, free = said
    assert taken == free
    assert "administrator has to activate it" in taken[0][1]["message"]
    unknown = await sign_in(fresh_address(), f"nobody-{uuid4().hex[:8]}@example.com")
    refused = (401, "Wrong login, or the account is not active.")
    assert (unknown.status_code, unknown.json()["error"]["message"]) == refused
    assert taken[1:] == [refused] * tries


@pytest.mark.parametrize("why", ["was_in_use", "made_by_an_administrator", "deleted_organization"])
async def test_a_disabled_account_still_looks_like_a_wrong_password(
    db_session, org, why: str
) -> None:
    fields: dict[str, Any] = {
        "was_in_use": {"last_login": datetime.now(UTC)},
        "made_by_an_administrator": {"created_by": uuid4()},
        "deleted_organization": {},
    }[why]
    user = await account(db_session, org, "viewer", is_active=False, **fields)
    if why == "deleted_organization":
        org.deleted_at = datetime.now(UTC)
        await db_session.flush()
    address = fresh_address()

    answer = await sign_in(address, user.email)

    assert answer.status_code == 401, answer.text
    assert await _failures(db_session, address) == 1


async def test_the_administrators_are_told_of_a_registration(
    db_session, org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nobody was, so the person waited until somebody opened the user list. A flood of
    registrations is one unread notice."""
    await db_session.execute(
        update(Organization)
        .where(Organization.id != org.id, Organization.deleted_at.is_(None))
        .values(deleted_at=datetime.now(UTC))
    )
    admin = await account(db_session, org, "org_admin")
    platform = await account(db_session, None, "super_admin")
    others = [
        await account(db_session, org, "operator"),
        await account(db_session, org, "org_admin", is_active=False),
        await account(db_session, await organization(db_session), "org_admin"),
    ]
    await db_session.execute(
        update(Organization)
        .where(Organization.id == others[2].organization_id)
        .values(is_active=False, deleted_at=datetime.now(UTC))
    )

    async def notices(user: User) -> list[InAppNotification]:
        found = await db_session.scalars(
            select(InAppNotification).where(InAppNotification.user_id == user.id)
        )
        return list(found)

    def new() -> str:
        return f"new-{uuid4().hex[:10]}@example.com"

    for _ in range(2):
        assert await _register(monkeypatch, new()) == 201
    for user in (admin, platform):
        [notice] = await notices(user)
        assert (notice.action_url, notice.category) == ("/users", "user")
        assert "waits for activation" in notice.title
    assert [await notices(user) for user in others] == [[], [], []]

    # Read, and somebody else registers. An address that is known already is no news.
    [notice] = await notices(admin)
    notice.read = True
    await db_session.flush()
    assert await _register(monkeypatch, admin.email) == 201
    assert len(await notices(admin)) == 1
    assert await _register(monkeypatch, new()) == 201
    assert len(await notices(admin)) == 2


async def test_registration_does_not_tell_which_accounts_exist(
    db_session, org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An address registered in another case is the same account (E287), and the answer
    is the same as for a new one."""
    user = await account(db_session, org, email=f"Known.{uuid4().hex[:10]}@example.com")
    hashed: list[str] = []

    def count(password: str) -> str:
        hashed.append(password)
        return get_password_hash(password)

    monkeypatch.setattr(auth_routes, "get_password_hash", count)
    assert await _register(monkeypatch, user.email.lower()) == 201
    assert hashed == [PASSWORD], "the time that takes would tell a new address from this one"
    count = await db_session.scalar(
        select(func.count(User.id)).where(func.lower(User.email) == user.email.lower())
    )
    assert count == 1
