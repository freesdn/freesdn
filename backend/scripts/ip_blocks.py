# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""List the blocked addresses and lift blocks, without signing in.

A blocked address cannot sign in, and only a super administrator lifts a block in the
web interface. When nobody can get there, run this on the server, in the folder with
docker-compose.yml. <tier> is the installed one, lite, pro or max; an installation with a
plain .env file leaves the --env-file option out:

    docker compose --env-file .env.<tier> exec api python scripts/ip_blocks.py list
    docker compose --env-file .env.<tier> exec api python scripts/ip_blocks.py lift 192.0.2.10
    docker compose --env-file .env.<tier> exec api python scripts/ip_blocks.py lift --all

Lifting a block is recorded as a security event. Failed sign-ins from before it do not
block the address again.
"""

import argparse
import asyncio
import os
import sys
from datetime import UTC, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy.ext.asyncio import AsyncSession  # noqa: E402

from app.db.session import async_session_factory  # noqa: E402
from app.services.security_audit import PersistentSecurityAuditService as Svc  # noqa: E402

REASON = "lifted on the server with ip_blocks.py"


async def list_blocks(session: AsyncSession) -> list[str]:
    """Print every block that is in force, and return the addresses."""
    blocks, page = [], 1
    while True:
        rows, total = await Svc.get_blocked_ips(session, page=page, page_size=200)
        blocks += rows
        page += 1
        if not rows or len(blocks) >= total:
            break
    # One that has ended stays in the table until it is cleared, and refuses nobody.
    now = datetime.now(UTC)
    blocks = [block for block in blocks if block.expires_at is None or block.expires_at > now]
    if not blocks:
        print("No address is blocked.")
    for block in blocks:
        ends = f"until {block.expires_at:%Y-%m-%d %H:%M %Z}" if block.expires_at else "for good"
        print(f"{block.ip_address:<40} {ends}  ({block.reason})")
    return [block.ip_address for block in blocks]


async def lift(session: AsyncSession, addresses: list[str]) -> int:
    """Lift the blocks of these addresses; the number of those that were not blocked."""
    missing = 0
    for address in addresses:
        block = await Svc.unblock_ip(session, address, reason=REASON)
        if block is None:
            print(f"{address} is not blocked.")
            missing += 1
            continue
        await Svc.create_security_event(
            session,
            event_type="ip_unblocked",
            category="authentication",
            severity="medium",
            ip_address=block.ip_address,
            success=True,
            outcome="unblocked",
            details={"reason": REASON},
        )
        print(f"{address} can sign in again.")
    await session.commit()
    return missing


async def run(args: argparse.Namespace) -> int:
    async with async_session_factory() as session:
        if args.command == "list":
            await list_blocks(session)
            return 0
        addresses = await list_blocks(session) if args.all else [args.address]
        return 1 if await lift(session, addresses) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="Show the blocked addresses")
    lifting = commands.add_parser("lift", help="Lift the block of one address, or all blocks")
    which = lifting.add_mutually_exclusive_group(required=True)
    which.add_argument("address", nargs="?", help="The blocked address")
    which.add_argument("--all", action="store_true", help="Lift every block")
    return asyncio.run(run(parser.parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
