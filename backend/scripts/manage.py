# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN Account Management CLI.

Secure CLI tool for superuser account operations. Requires direct
server/container access — no HTTP endpoints exposed.

Usage, in the folder with docker-compose.yml. <tier> is the installed one, lite, pro or
max; an installation with a plain .env file leaves the --env-file option out:
    docker compose --env-file .env.<tier> exec api python scripts/manage.py <command>

Commands:
    unlock-user --email user@example.com
    reset-password --email user@example.com
    remove-mfa --email user@example.com
    create-user --email user@example.com --username user
    list-users
    disable-user --email user@example.com
    enable-user --email user@example.com
"""

import argparse
import getpass
import os
import re
import sys
import traceback
from datetime import UTC, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine, text

_PASSWORD_NOTE = (
    "Note: a password on the command line stays in the shell history, and the process list "
    "shows it. Leave --password out to type it at a prompt."
)


def _get_sync_url() -> str:
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        from app.core.config import settings
        url = str(settings.DATABASE_URL)
    url = re.sub(r"postgresql\+asyncpg://", "postgresql+psycopg://", url)
    return url


def _get_engine():
    return create_engine(_get_sync_url())


async def _record(db, action: str, user, details: str) -> None:
    """Write the operation's audit row in the operation's own transaction, through
    AuditService, which signs it into the log's chain. The database refuses a plain
    INSERT, and that refusal rolled the operation back after it had been reported as
    done (E555). Raises when the row cannot be written."""
    from app.services.audit import AuditService

    await AuditService(db).log(
        action=action,
        resource_type="user",
        resource_id=user.id,
        resource_name=user.email,
        organization_id=user.organization_id,
        actor_type="system",
        actor_name="manage.py",
        ip_address="127.0.0.1",
        extra_metadata={"details": details},
        strict=True,
    )


def _change_user(email: str, action: str, decide) -> None:
    """Change one account, with its audit row in the same transaction, and report success
    only once the saved account says so.

    ``decide(user)`` returns the new column values, the audit detail and the success
    message, or None when there is nothing to do.
    """
    import asyncio

    asyncio.run(_change_user_async(email, action, decide))


async def _change_user_async(email: str, action: str, decide) -> None:
    from sqlalchemy import func, select, update

    from app.db.session import async_session_factory
    from app.models.api_keys import revoke_user_api_keys
    from app.models.core import User, UserSession

    async with async_session_factory() as db:
        # Found as the sign-in finds it: whatever the case, and never a deleted account,
        # which keeps its address when a new one has the same.
        same_email = func.lower(User.email) == email.lower()
        user = await db.scalar(
            select(User)
            .where(same_email, User.deleted_at.is_(None))
            .order_by((User.email == email).desc(), User.created_at.asc())
            .limit(1)
        )
        if user is None:
            deleted = await db.scalar(select(User.id).where(same_email).limit(1))
            if deleted is None:
                print(f"Error: No user found with email '{email}'")
            else:
                print(
                    f"Error: The account with email '{email}' was deleted. Nothing was "
                    "changed; create a new one with create-user."
                )
            sys.exit(1)
        decision = decide(user)
        if decision is None:
            return
        values, details, message = decision
        if values.keys() & {"hashed_password", "is_active", "mfa_enabled"}:
            # As the page does: whoever had the old password, or was signed in when the
            # account was switched or lost its MFA, is signed out. A new password ends the
            # API keys too.
            # Read again, for the prompt may have taken minutes. Not locked against rows that
            # only refer to the account: the record below waits for the audit chain, which a
            # sign-in of this account holds while its security event waits here.
            await db.refresh(user, with_for_update={"key_share": True})
            values["token_version"] = user.token_version + 1
            if "hashed_password" in values:
                await revoke_user_api_keys(db, user.id)
            await db.execute(
                update(UserSession)
                .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
                .values(revoked_at=datetime.now(UTC), is_revoked=True)
            )
        for field, value in values.items():
            setattr(user, field, value)
        await db.flush()
        await _record(db, action, user, details)
        await db.commit()
        user_id = user.id

    async with async_session_factory() as db:
        saved = await db.get(User, user_id)
        if saved is None or any(getattr(saved, f) != v for f, v in values.items()):
            print("Error: the change was not saved.", file=sys.stderr)
            sys.exit(1)
    print(message)


def cmd_unlock_user(args):
    """Unlock a locked user account."""

    def decide(user):
        attempts, locked_until = user.failed_login_attempts, user.locked_until
        print(f"User: {user.username} ({user.email})")
        print(f"  Failed attempts: {attempts}")
        print(f"  Locked until:    {locked_until or 'Not locked'}")
        if attempts == 0 and locked_until is None:
            print("Account is not locked. Nothing to do.")
            return None
        return (
            {"failed_login_attempts": 0, "locked_until": None},
            f"Unlocked by CLI (was: {attempts} attempts, locked_until={locked_until})",
            "Account unlocked successfully.",
        )

    _change_user(args.email, "manage.unlock_user", decide)


def cmd_reset_password(args):
    """Reset a user's password."""
    from app.core.security import get_password_hash

    def decide(user):
        print(f"User: {user.username} ({user.email})")
        if args.password:
            password = args.password
        else:
            password = getpass.getpass("New password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Error: Passwords do not match")
                sys.exit(1)
        if not password:
            print("Error: Password cannot be empty")
            sys.exit(1)
        return (
            {
                "hashed_password": get_password_hash(password),
                "failed_login_attempts": 0,
                "locked_until": None,
                "mfa_pending_secret": None,
                "mfa_pending_backup_codes": None,
            },
            "Password reset by CLI",
            "Password reset successfully. Account also unlocked. Its sessions and API keys "
            "have ended.",
        )

    _change_user(args.email, "manage.reset_password", decide)


def cmd_remove_mfa(args):
    """Remove MFA from an account, as an administrator does on the Users page.

    For the one nobody else can help: an administrator whose phone is lost, or an account
    that somebody else set up MFA for. A new password does not remove it.
    """

    def decide(user):
        print(f"User: {user.username} ({user.email})")
        if not user.mfa_enabled and not user.mfa_pending_secret:
            print("MFA is not set up for this account. Nothing to do.")
            return None
        return (
            {
                "mfa_enabled": False,
                "mfa_secret": None,
                "mfa_backup_codes": None,
                "mfa_pending_secret": None,
                "mfa_pending_backup_codes": None,
                "mfa_last_totp_step": None,
            },
            "MFA removed by CLI",
            "MFA removed successfully. The account's sessions have ended. If somebody else set "
            "it up, use reset-password too: that also ends the API keys.",
        )

    _change_user(args.email, "manage.remove_mfa", decide)


def cmd_create_user(args):
    """Create a new user account (dev / admin bootstrap).

    Builds the row via the ORM (same path as ``scripts/seed_demo_data``) so all
    model defaults apply and the account is immediately usable. Attaches it to
    the org from ``--org-slug``, else the first existing org, else a fresh
    ``default`` org. Like the seed, this bypasses the HTTP password-policy
    (it's a local bootstrap tool) — choose a strong password for anything real.
    """
    import asyncio

    asyncio.run(_create_user_async(args))


async def _create_user_async(args) -> None:
    from uuid import uuid4

    from sqlalchemy import func, or_, select

    from app.core.security import get_password_hash
    from app.db.session import async_session_factory
    from app.models.core import Organization, User, UserRole

    try:
        role = UserRole(args.role)
    except ValueError:
        valid = ", ".join(r.value for r in UserRole)
        print(f"Error: invalid --role {args.role!r}; choose one of: {valid}")
        sys.exit(1)
    # As the Users page asks for: such an account could not be saved there (E1049).
    if not 3 <= len(args.username) <= 100:
        print("Error: --username must have 3 to 100 characters")
        sys.exit(1)

    if args.password:
        password = args.password
    else:
        password = getpass.getpass("New password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match")
            sys.exit(1)
    if not password:
        print("Error: Password cannot be empty")
        sys.exit(1)

    async with async_session_factory() as db:
        dupe = (
            await db.execute(
                select(User)
                .where(
                    User.deleted_at.is_(None),
                    or_(
                        func.lower(User.email) == args.email.lower(),
                        User.username == args.username,
                    ),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if dupe is not None:
            print(
                f"Error: a user with email {args.email!r} or username "
                f"{args.username!r} already exists (id={dupe.id}). "
                "Use reset-password to change its password instead."
            )
            sys.exit(1)

        org = None
        if args.org_slug:
            org = (
                await db.execute(
                    select(Organization).where(Organization.slug == args.org_slug)
                )
            ).scalar_one_or_none()
            if org is None:
                print(f"Error: no organization with slug {args.org_slug!r}")
                sys.exit(1)
        if org is None:
            org = (await db.execute(select(Organization).limit(1))).scalar_one_or_none()
        if org is None:
            org = Organization(
                id=uuid4(),
                name="Default Organization",
                slug="default",
                description="Created by manage.py create-user",
                is_active=True,
                settings={"setup_completed": True},
            )
            db.add(org)
            await db.flush()
            print(f"Created organization: {org.name} (slug={org.slug}, id={org.id})")

        user = User(
            id=uuid4(),
            email=args.email,
            username=args.username,
            full_name=args.full_name or args.username,
            hashed_password=get_password_hash(password),
            role=role,
            is_active=True,
            is_verified=True,
            organization_id=org.id,
        )
        db.add(user)
        await db.flush()
        await _record(db, "manage.create_user", user, f"Created by CLI (role={role.value})")
        await db.commit()
        print(
            f"Created user: {user.email} (username={user.username}, "
            f"role={role.value}, org={org.slug}, id={user.id})"
        )


def cmd_list_users(args):
    """List all users with their status."""
    engine = _get_engine()
    try:
        with engine.connect() as conn:
            result = conn.execute(
                text(
                    "SELECT username, "
                    "email || CASE WHEN deleted_at IS NULL THEN '' ELSE ' (deleted)' END, "
                    "is_active, role, "
                    "failed_login_attempts, locked_until, last_login "
                    "FROM core.users ORDER BY username"
                )
            )
            rows = result.fetchall()
            if not rows:
                print("No users found.")
                return

            print(f"{'Username':<20} {'Email':<30} {'Active':<8} {'Role':<12} {'Attempts':<10} {'Locked Until':<22} {'Last Login'}")
            print("-" * 130)
            now = datetime.now(UTC)
            for username, email, active, role, attempts, locked_until, last_login in rows:
                locked_str = ""
                if locked_until:
                    if locked_until.tzinfo is None:
                        locked_until = locked_until.replace(tzinfo=UTC)
                    if locked_until > now:
                        locked_str = str(locked_until.strftime("%Y-%m-%d %H:%M:%S"))
                    else:
                        locked_str = "(expired)"
                else:
                    locked_str = "-"
                login_str = last_login.strftime("%Y-%m-%d %H:%M:%S") if last_login else "Never"
                print(f"{username:<20} {email:<30} {'Yes' if active else 'No':<8} {role or 'N/A':<12} {attempts or 0:<10} {locked_str:<22} {login_str}")
    finally:
        engine.dispose()


def _set_active(args, active: bool, word: str) -> None:
    from app.core.organization_access import NO_SIGN_IN_LOCK

    def decide(user):
        if user.is_active == active:
            state = "active" if active else "disabled"
            print(f"User {user.username} ({user.email}) is already {state}.")
            return None
        return (
            {"is_active": active, **(NO_SIGN_IN_LOCK if active else {})},
            f"{word.capitalize()} by CLI",
            f"User {user.username} ({user.email}) has been {word}.",
        )

    _change_user(args.email, f"manage.{word[:-1]}_user", decide)


def cmd_disable_user(args):
    """Disable a user account."""
    _set_active(args, False, "disabled")


def cmd_enable_user(args):
    """Enable a disabled user account."""
    _set_active(args, True, "enabled")


def main():
    parser = argparse.ArgumentParser(
        prog="manage.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # unlock-user
    p_unlock = subparsers.add_parser("unlock-user", help="Unlock a locked user account")
    p_unlock.add_argument("--email", required=True, help="User email address")
    p_unlock.set_defaults(func=cmd_unlock_user)

    # reset-password
    p_reset = subparsers.add_parser("reset-password", help="Reset a user's password")
    p_reset.add_argument("--email", required=True, help="User email address")
    p_reset.add_argument(
        "--password", default=None, help="New password; better left out and typed at the prompt"
    )
    p_reset.set_defaults(func=cmd_reset_password)

    # remove-mfa
    p_mfa = subparsers.add_parser("remove-mfa", help="Remove MFA from an account")
    p_mfa.add_argument("--email", required=True, help="User email address")
    p_mfa.set_defaults(func=cmd_remove_mfa)

    # create-user
    p_create = subparsers.add_parser("create-user", help="Create a new user account")
    p_create.add_argument("--email", required=True, help="User email address")
    p_create.add_argument("--username", required=True, help="Login username")
    p_create.add_argument(
        "--password", default=None, help="Password; better left out and typed at the prompt"
    )
    p_create.add_argument(
        "--role", default="super_admin",
        help="Role: super_admin | org_admin | site_admin | operator | viewer",
    )
    p_create.add_argument("--full-name", default=None, dest="full_name", help="Display name")
    p_create.add_argument(
        "--org-slug", default=None, dest="org_slug",
        help="Attach to this org slug (default: first existing org, else create 'default')",
    )
    p_create.set_defaults(func=cmd_create_user)

    # list-users
    p_list = subparsers.add_parser("list-users", help="List all users with status")
    p_list.set_defaults(func=cmd_list_users)

    # disable-user
    p_disable = subparsers.add_parser("disable-user", help="Disable a user account")
    p_disable.add_argument("--email", required=True, help="User email address")
    p_disable.set_defaults(func=cmd_disable_user)

    # enable-user
    p_enable = subparsers.add_parser("enable-user", help="Enable a disabled user account")
    p_enable.add_argument("--email", required=True, help="User email address")
    p_enable.set_defaults(func=cmd_enable_user)

    args = parser.parse_args()
    if getattr(args, "password", None):
        print(_PASSWORD_NOTE, file=sys.stderr)
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        traceback.print_exc(file=sys.stderr)
        print(f"Command failed: {e}", file=sys.stderr)
        sys.exit(1)
