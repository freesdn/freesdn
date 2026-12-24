# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1083: the first setup of MFA asks who it is, as every later one does.

Whoever had taken over a session of an account without MFA could set up an app of their own.
Every session ended with it, and the owner could not get past the code: a password reset does
not remove MFA.

An account that signs in only through SSO has no password here, and no code before its first
setup. It needs a sign-in of the last minutes instead.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pyotp
import pytest
from sqlalchemy import delete, func, select, update

from app.core import security_utils
from app.core.cookies import ACCESS_COOKIE
from app.core.security import create_access_token, get_password_hash
from app.core.security_utils import encrypt_field
from app.models.core import User, UserSession
from app.models.security_audit import AuditLogRecord
from app.services.sso import SSOService
from app.tasks.maintenance import _reapable_user_sessions
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    organization,
    use_session,
)

SETUP, ENABLE = "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable"
CHANGE, DISABLE = "/api/v1/auth/password", "/api/v1/auth/mfa/disable"
RESET = "/api/v1/auth/password/reset"
ASKS = "Password confirmation is required to set up MFA."


@pytest.fixture
async def user(db_session, monkeypatch: pytest.MonkeyPatch) -> User:
    use_session(db_session, monkeypatch)
    return await account(db_session, await organization(db_session))


async def _session_of(user: User) -> dict[str, Any]:
    async with client_from(fresh_address()) as client:
        answer = await client.post(
            "/api/v1/auth/token", data={"username": user.email, "password": PASSWORD}
        )
    assert answer.status_code == 200, answer.text
    return dict(answer.json())


async def _post(session: dict[str, Any], route: str, body: Any = None) -> httpx.Response:
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + session["access_token"]
        return await client.post(route, json=body)


def _said(answer: httpx.Response) -> str:
    return str(answer.json()["error"]["message"])


@pytest.mark.parametrize("body", [None, {}, {"password": ""}, {"password": "Wrong-1!"}], ids=str)
async def test_the_first_setup_asks_for_the_password(user: User, body: Any) -> None:
    session = await _session_of(user)
    refused = await _post(session, SETUP, body)
    assert refused.status_code == 403, refused.text
    assert _said(refused) == ASKS
    assert user.mfa_pending_secret is None and "secret" not in refused.json()


async def test_the_owner_sets_it_up_with_the_password(user: User) -> None:
    session = await _session_of(user)
    setup = await _post(session, SETUP, {"password": PASSWORD})
    assert setup.status_code == 200, setup.text
    code = pyotp.TOTP(setup.json()["secret"]).now()
    enabled = await _post(session, ENABLE, {"code": code})
    assert enabled.status_code == 200, enabled.text
    assert user.mfa_enabled is True


async def test_guessing_there_ends_the_sessions(user: User) -> None:
    """The count is the one of the other changes: the tenth wrong one ends them."""
    session = await _session_of(user)
    answers = [await _post(session, SETUP, {"password": f"Wrong-{n}!"}) for n in range(10)]
    assert [a.status_code for a in answers] == [403] * 9 + [429]
    assert (await _post(session, SETUP, {"password": PASSWORD})).status_code == 401


@pytest.mark.parametrize("route", [SETUP, CHANGE, DISABLE])
async def test_the_last_attempts_say_what_comes(user: User, route: str) -> None:
    """E1084: the end of every session and key came without a warning."""
    session = await _session_of(user)
    first = {SETUP: ASKS, CHANGE: "Current password is incorrect", DISABLE: "Incorrect password"}
    said = []
    for number in range(9):
        body = {"password": f"Wrong-{number}!"}
        if route == CHANGE:
            body = {"current_password": f"Wrong-{number}!", "new_password": "Another-Horse-7!"}
        said.append(_said(await _post(session, route, body)))
    assert said[:6] == [first[route]] * 6
    end = "After that your account is signed out on every device, and its API keys are revoked."
    begin = first[route].removesuffix(".")
    assert said[6:] == [
        f"{begin}. 3 attempts left. {end}",
        f"{begin}. 2 attempts left. {end}",
        f"{begin}. 1 attempt left. {end}",
    ]


@pytest.fixture
async def through_sso(db_session, user: User) -> tuple[User, dict[str, Any]]:
    """An account without a password here, and its session."""
    session = await _session_of(user)
    user.hashed_password = "!SSO_MANAGED"
    await db_session.flush()
    return user, session


async def _signed_in_before(db_session, user: User, minutes: int) -> None:
    then = datetime.now(UTC) - timedelta(minutes=minutes)
    await db_session.execute(
        update(UserSession).where(UserSession.user_id == user.id).values(created_at=then)
    )


async def test_an_sso_account_sets_it_up_after_a_sign_in(through_sso) -> None:
    """It has nothing to confirm with, and an administrator's own MFA is what a reset for
    somebody else asks for."""
    user, session = through_sso
    setup = await _post(session, SETUP)
    assert setup.status_code == 200, setup.text
    enabled = await _post(session, ENABLE, {"code": pyotp.TOTP(setup.json()["secret"]).now()})
    assert enabled.status_code == 200, enabled.text
    assert user.mfa_enabled is True


@pytest.mark.parametrize("refreshed", [False, True])
async def test_an_sso_account_needs_a_recent_sign_in(
    db_session, through_sso, refreshed: bool
) -> None:
    """A session somebody took over later. A refresh is no sign-in."""
    user, session = through_sso
    await _signed_in_before(db_session, user, 11)
    if refreshed:
        session = await _refreshed(session)
    refused = await _post(session, SETUP, {"password": "anything"})
    assert refused.status_code == 403, refused.text
    assert "sign in again and start the setup within 10 minutes" in _said(refused)
    assert user.mfa_pending_secret is None

    # Another sign-in of the same account: its own session is what counts.
    user.hashed_password = get_password_hash(PASSWORD)
    await db_session.flush()
    new = await _session_of(user)
    user.hashed_password = "!SSO_MANAGED"
    await db_session.flush()
    assert (await _post(session, SETUP)).status_code == 403
    assert (await _post(new, SETUP)).status_code == 200
    rows = await db_session.scalars(select(UserSession.id).where(UserSession.user_id == user.id))
    assert len(list(rows)) == 2


async def _refreshed(session: dict[str, Any]) -> dict[str, Any]:
    async with client_from(fresh_address()) as client:
        answer = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": session["refresh_token"]}
        )
    assert answer.status_code == 200, answer.text
    return {"access_token": answer.cookies[ACCESS_COOKIE]}


async def test_a_refresh_without_its_row_is_no_sign_in(db_session, through_sso) -> None:
    """E1083: the cleanup had removed the session's row, and the refresh made a new one with
    the time of now: a session of any age had signed in just before."""
    user, session = through_sso
    await db_session.execute(delete(UserSession).where(UserSession.user_id == user.id))
    session = await _refreshed(session)
    refused = await _post(session, SETUP)
    assert refused.status_code == 403, refused.text
    assert "sign in again and start the setup within 10 minutes" in _said(refused)
    assert user.mfa_pending_secret is None
    # The session itself is as good as before, and in the list.
    rows = await db_session.scalars(
        select(UserSession.revoked_at).where(UserSession.user_id == user.id)
    )
    assert list(rows) == [None]


async def test_the_cleanup_leaves_the_session_of_an_sso_sign_in(db_session, user: User) -> None:
    """E1083: its row had no end, so the cleanup took it after one idle day, while its refresh
    token went on for days."""
    issued = await SSOService(db_session)._issue_tokens(user)
    now = datetime.now(UTC)
    day = timedelta(days=1)
    await db_session.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id)
        .values(created_at=now - 2 * day, last_used_at=now - 2 * day)
    )
    taken = select(UserSession.id).where(
        UserSession.user_id == user.id, _reapable_user_sessions(now, now - day, now - 30 * day)
    )
    assert list(await db_session.scalars(taken)) == []
    # It ends with the token it is about.
    ends = await db_session.scalar(
        select(UserSession.expires_at).where(UserSession.user_id == user.id)
    )
    assert now + day < ends < now + 30 * day
    later = await _refreshed({"refresh_token": issued.refresh_token})
    refused = await _post(later, SETUP, {"password": "Wrong-1!"})
    assert refused.status_code == 403, refused.text


async def _begun(user: User, session: dict[str, Any]) -> str:
    """The secret of a setup that waits for its first code."""
    setup = await _post(session, SETUP, {"password": PASSWORD})
    assert setup.status_code == 200, setup.text
    return str(setup.json()["secret"])


@pytest.mark.parametrize(("minutes", "status"), [(14, 200), (16, 400)])
async def test_a_setup_waits_fifteen_minutes(
    db_session, user: User, minutes: int, status: int
) -> None:
    """E1083: one that nobody finished stayed, and any session could finish it later."""
    session = await _session_of(user)
    secret = await _begun(user, session)
    then = int((datetime.now(UTC) - timedelta(minutes=minutes)).timestamp())
    token = security_utils._get_fernet().encrypt_at_time(secret.encode(), then).decode()
    user.mfa_pending_secret = "fernet:" + token
    await db_session.flush()

    answer = await _post(session, ENABLE, {"code": pyotp.TOTP(secret).now()})
    assert answer.status_code == status, answer.text
    assert user.mfa_enabled is (status == 200)
    assert (user.mfa_pending_secret, user.mfa_pending_backup_codes) == (None, None)
    if status == 400:
        assert _said(answer) == "This MFA setup has expired. Start it again."


@pytest.mark.parametrize("change", ["password", "reset", "disable", "everywhere"])
async def test_a_setup_ends_with_the_sessions(db_session, user: User, change: str) -> None:
    """E1083: the owner changed the password, and whoever had begun a setup before could
    still finish it with a session."""
    if change == "disable":
        user.mfa_enabled, user.mfa_secret = True, encrypt_field(pyotp.random_base32())
        await db_session.flush()
        session = {
            "access_token": create_access_token(
                subject=str(user.id), token_version=user.token_version
            )
        }
    else:
        session = await _session_of(user)
    secret = await _begun(user, session)
    another = "Another-Horse-7!"
    route, body = {
        "password": (CHANGE, {"current_password": PASSWORD, "new_password": another}),
        "reset": (
            RESET,
            {
                "token": create_access_token(
                    subject=str(user.id),
                    token_version=user.token_version,
                    extra_claims={"type": "password_reset"},
                ),
                "new_password": another,
            },
        ),
        "disable": (DISABLE, {"password": PASSWORD}),
        "everywhere": ("/api/v1/auth/logout-all", None),
    }[change]
    done = await _post(session, route, body)
    assert done.status_code == 200, done.text
    assert (user.mfa_pending_secret, user.mfa_pending_backup_codes) == (None, None)

    later = create_access_token(subject=str(user.id), token_version=user.token_version)
    code = pyotp.TOTP(secret).now()
    refused = await _post({"access_token": later}, ENABLE, {"code": code})
    assert refused.status_code == 400, refused.text
    assert user.mfa_enabled is False


async def test_guessing_the_code_of_a_setup_ends_the_sessions(db_session, user: User) -> None:
    """E1083: wrong codes were not counted here, so a session could guess the code of a setup
    somebody else had begun. The end is the one of a wrong code elsewhere."""
    session = await _session_of(user)
    secret = await _begun(user, session)
    now = pyotp.TOTP(secret).now()
    wrong = f"{(int(now) + 500000) % 1000000:06d}"
    answers = [await _post(session, ENABLE, {"code": wrong}) for _ in range(5)]
    assert [a.status_code for a in answers] == [400] * 4 + [429]
    assert _said(answers[0]) == "Invalid MFA code"
    assert _said(answers[3]).startswith("Invalid MFA code. 1 attempt left. After that ")
    assert _said(answers[4]).startswith("Too many wrong codes. Your account is signed out")
    assert (await _post(session, ENABLE, {"code": now})).status_code == 401
    assert (user.mfa_enabled, user.mfa_pending_secret) == (False, None)
    failures = await db_session.scalar(
        select(func.count(AuditLogRecord.id)).where(
            AuditLogRecord.actor_id == str(user.id), AuditLogRecord.action == "mfa_change"
        )
    )
    assert failures == 5


async def test_mfa_is_not_confirmed_without_a_setup(db_session, user: User) -> None:
    """E1083: with nothing begun, the code was compared with the one in use, as often as
    one liked."""
    session = await _session_of(user)
    secret = pyotp.random_base32()
    user.mfa_enabled, user.mfa_secret = True, encrypt_field(secret)
    await db_session.flush()
    for code in ("000000", pyotp.TOTP(secret).now()):
        refused = await _post(session, ENABLE, {"code": code})
        assert refused.status_code == 400, refused.text
        assert _said(refused) == "Call /auth/mfa/setup first"
