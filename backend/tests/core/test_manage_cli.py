# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``scripts/manage.py`` saves what it says it saved (E555).

Its audit row was a plain INSERT, which the database refuses because the log is a signed
chain. The refusal rolled the change back after "Account unlocked successfully.", so an
administrator who was locked out stayed locked out.

The command runs as the operator runs it, in a process of its own on committed rows.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_password_hash, verify_password
from app.db.session import create_test_engine
from app.models.api_keys import APIKey
from app.models.core import Organization, User, UserSession
from app.models.security_audit import AuditLogRecord

BACKEND = Path(__file__).resolve().parents[2]
OLD, NEW = "Old-Horse-Battery-9!", "New-Horse-Battery-9!"

#: The command, with an audit log that cannot be written.
_WITHOUT_AUDIT = """
import runpy, sys
sys.path.insert(0, ".")
from app.services.audit import AuditService

async def refuse(*args, **kwargs):
    raise RuntimeError("the audit log is not writable")

AuditService.persist_record = refuse
sys.argv = ["manage.py", *sys.argv[1:]]
runpy.run_path("scripts/manage.py", run_name="__main__")
"""


@asynccontextmanager
async def _database() -> AsyncIterator[AsyncSession]:
    engine = create_test_engine()
    try:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            yield db
    finally:
        await engine.dispose()


@pytest.fixture
async def locked() -> AsyncIterator[User]:
    """An administrator who is locked out. The audit rows stay: they are a chain."""
    org = Organization(id=uuid4(), name="CLI fixture", slug="cli-" + uuid4().hex)
    user = User(
        id=uuid4(),
        organization_id=org.id,
        email=f"cli-{uuid4().hex}@example.com",
        username="cli-" + uuid4().hex,
        hashed_password=get_password_hash(OLD),
        role="org_admin",
        is_active=True,
        failed_login_attempts=5,
        locked_until=datetime.now(UTC) + timedelta(hours=1),
    )
    async with _database() as db:
        db.add(org)
        await db.flush()
        db.add(user)
        await db.commit()
    yield user
    async with _database() as db:
        await db.execute(delete(User).where(User.organization_id == org.id))
        await db.execute(delete(Organization).where(Organization.id == org.id))
        await db.commit()


async def _run(*command: str) -> tuple[int, str]:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        *command,
        cwd=BACKEND,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await asyncio.wait_for(process.communicate(), timeout=90)
    return process.returncode or 0, output.decode()


async def _saved(email: str) -> tuple[User, list[AuditLogRecord]]:
    async with _database() as db:
        user = (await db.scalars(select(User).where(User.email == email))).one()
        rows = await db.scalars(
            select(AuditLogRecord)
            .where(AuditLogRecord.resource_id == str(user.id))
            .order_by(AuditLogRecord.append_sequence)
        )
        return user, list(rows)


async def test_unlocking_an_account_unlocks_it(locked) -> None:
    code, output = await _run("scripts/manage.py", "unlock-user", "--email", locked.email)
    assert code == 0 and "Account unlocked successfully." in output, output
    user, rows = await _saved(locked.email)
    assert (user.failed_login_attempts, user.locked_until) == (0, None)
    assert [(r.action, r.actor_name, r.organization_id) for r in rows] == [
        ("manage.unlock_user", "manage.py", locked.organization_id)
    ]
    assert rows[0].row_hmac


async def test_a_new_password_is_saved_and_not_recorded(locked) -> None:
    code, output = await _run(
        "scripts/manage.py", "reset-password", "--email", locked.email, "--password", NEW
    )
    assert code == 0 and "Password reset successfully." in output, output
    user, rows = await _saved(locked.email)
    assert verify_password(NEW, user.hashed_password)
    assert user.locked_until is None
    assert [r.action for r in rows] == ["manage.reset_password"]
    assert NEW not in str(rows[0].extra_metadata) and NEW not in output


async def test_an_account_is_switched_off_and_on(locked) -> None:
    for command, active in (("disable-user", False), ("enable-user", True)):
        code, output = await _run("scripts/manage.py", command, "--email", locked.email)
        assert code == 0, output
        user, rows = await _saved(locked.email)
        assert user.is_active is active, output
        assert rows[-1].action == f"manage.{command.replace('-', '_')}"


async def test_a_created_account_is_recorded(locked) -> None:
    async with _database() as db:
        org = await db.get(Organization, locked.organization_id)
    email = f"made-{uuid4().hex}@example.com"
    command = f"scripts/manage.py create-user --email {email} --username {uuid4().hex}"
    code, output = await _run(
        *command.split(), "--role", "viewer", "--org-slug", org.slug, "--password", NEW
    )
    assert code == 0, output
    user, rows = await _saved(email)
    assert user.organization_id == org.id
    assert [r.action for r in rows] == ["manage.create_user"]


@pytest.mark.parametrize("name", ["jo", "j" * 101])
async def test_a_username_the_users_page_would_refuse_is_refused(locked, name: str) -> None:
    """E1049: one of two letters was made here, and then the list of users did not open."""
    email = f"made-{uuid4().hex}@example.com"
    command = f"scripts/manage.py create-user --email {email} --username {name} --password {NEW}"
    code, output = await _run(*command.split())
    assert (code, "3 to 100 characters" in output) == (1, True), output
    async with _database() as db:
        assert await db.scalar(select(User.id).where(User.email == email)) is None


async def test_a_change_that_cannot_be_recorded_is_an_error_and_no_change(locked) -> None:
    code, output = await _run("-c", _WITHOUT_AUDIT, "unlock-user", "--email", locked.email)
    assert code == 1, output
    assert "successfully" not in output
    user, rows = await _saved(locked.email)
    assert user.failed_login_attempts == 5 and user.locked_until is not None
    assert rows == []


async def _deleted_twin(user: User, email: str) -> None:
    async with _database() as db:
        db.add(
            User(
                id=uuid4(),
                organization_id=user.organization_id,
                email=email,
                username="cli-" + uuid4().hex,
                hashed_password="!",
                role="viewer",
                is_active=False,
                deleted_at=datetime.now(UTC),
            )
        )
        await db.commit()


async def test_the_account_that_is_there_is_changed_not_a_deleted_one(locked) -> None:
    """A deleted account keeps its address: with both, the command stopped on an error."""
    await _deleted_twin(locked, locked.email)
    code, output = await _run("scripts/manage.py", "unlock-user", "--email", locked.email)
    assert code == 0 and "Account unlocked successfully." in output, output
    async with _database() as db:
        user = await db.get(User, locked.id)
    assert (user.failed_login_attempts, user.locked_until) == (0, None)


async def test_the_case_of_the_address_does_not_matter(locked) -> None:
    """As at the sign-in, which found the account the command said was not there."""
    code, output = await _run("scripts/manage.py", "unlock-user", "--email", locked.email.upper())
    assert code == 0 and "Account unlocked successfully." in output, output
    user, _ = await _saved(locked.email)
    assert (user.failed_login_attempts, user.locked_until) == (0, None)

    command = f"scripts/manage.py create-user --email {locked.email.upper()} --username"
    code, output = await _run(*command.split(), uuid4().hex, "--password", NEW)
    assert code == 1 and "already exists" in output, output


@pytest.mark.parametrize(
    ("command", "keys_end"),
    [(("reset-password", "--password", NEW), True), (("disable-user",), False)],
    ids=["reset-password", "disable-user"],
)
async def test_the_account_is_signed_out(locked, command: tuple[str, ...], keys_end: bool) -> None:
    """Whoever had the old password stayed signed in, and the account's keys went on
    working. The sessions of a disabled account worked again once it was enabled (E644);
    its keys do so on the page too."""
    now = datetime.now(UTC)
    session = UserSession(
        id=uuid4(),
        user_id=locked.id,
        refresh_token_hash=uuid4().hex,
        refresh_jti=uuid4().hex,
        created_at=now,
        expires_at=now + timedelta(days=1),
    )
    key = APIKey(
        id=uuid4(),
        user_id=locked.id,
        name="cli",
        key_prefix=uuid4().hex[:8],
        key_hash=uuid4().hex,
        scopes=[],
        is_active=True,
    )
    async with _database() as db:
        db.add_all([session, key])
        user = await db.get(User, locked.id)
        user.mfa_pending_secret, user.mfa_pending_backup_codes = "begun", "[]"
        await db.commit()
        before = user.token_version

    code, output = await _run("scripts/manage.py", *command, "--email", locked.email)
    assert code == 0 and ("sessions and API keys have ended" in output) is keys_end, output
    async with _database() as db:
        user = await db.get(User, locked.id)
        assert user.token_version == before + 1
        # A setup of MFA begun with the old password goes with it (E1083).
        assert (user.mfa_pending_secret is None) is keys_end
        ended = await db.get(UserSession, session.id)
        assert ended.is_revoked and ended.revoked_at is not None
        assert (await db.get(APIKey, key.id)).is_active is not keys_end


async def test_mfa_is_removed_from_an_account(locked) -> None:
    """E1083: whoever had taken over a session could set up MFA of their own. A new password
    does not remove it, and there was no command that does."""
    now = datetime.now(UTC)
    session = UserSession(
        id=uuid4(),
        user_id=locked.id,
        refresh_token_hash=uuid4().hex,
        refresh_jti=uuid4().hex,
        created_at=now,
        expires_at=now + timedelta(days=1),
    )
    async with _database() as db:
        user = await db.get(User, locked.id)
        before = user.token_version
        user.mfa_enabled, user.mfa_secret, user.mfa_backup_codes = True, "theirs", "[]"
        user.mfa_pending_secret, user.mfa_last_totp_step = "next", 7
        db.add(session)
        await db.commit()

    command = ("scripts/manage.py", "remove-mfa", "--email", locked.email)
    code, output = await _run(*command)
    assert code == 0 and "MFA removed successfully." in output, output
    user, rows = await _saved(locked.email)
    assert user.mfa_enabled is False
    assert not (user.mfa_secret or user.mfa_backup_codes or user.mfa_pending_secret)
    assert (user.mfa_last_totp_step, user.token_version) == (None, before + 1)
    assert [(r.action, r.actor_name) for r in rows] == [("manage.remove_mfa", "manage.py")]
    assert "theirs" not in str(rows[0].extra_metadata) + output
    async with _database() as db:
        assert (await db.get(UserSession, session.id)).is_revoked

    code, output = await _run(*command)
    assert code == 0 and "Nothing to do." in output, output
    user, rows = await _saved(locked.email)
    assert (user.token_version, len(rows)) == (before + 1, 1)


async def test_the_list_marks_a_deleted_account(locked) -> None:
    """With the same address twice, nothing said which of the two is there."""
    await _deleted_twin(locked, locked.email)
    code, output = await _run("scripts/manage.py", "list-users")
    assert code == 0, output
    marks = sorted("(deleted)" in line for line in output.splitlines() if locked.email in line)
    assert marks == [False, True], output


async def test_an_address_only_a_deleted_account_has_is_said_so(locked) -> None:
    """The deleted account was changed, and nobody could sign in with it."""
    email = f"gone-{uuid4().hex}@example.com"
    await _deleted_twin(locked, email)
    code, output = await _run("scripts/manage.py", "enable-user", "--email", email)
    assert code == 1 and "was deleted" in output, output

    # What it advises works: the address is free again.
    async with _database() as db:
        org = await db.get(Organization, locked.organization_id)
    command = f"scripts/manage.py create-user --email {email} --username {uuid4().hex}"
    code, output = await _run(
        *command.split(), "--role", "viewer", "--org-slug", org.slug, "--password", NEW
    )
    assert code == 0, output
