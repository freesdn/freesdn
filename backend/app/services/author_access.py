# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Whether whoever last saved something that runs by itself may still change it.

An alert rule whose author lost access is paused (G05-4). An SLA policy, a correlation
rule and a scan schedule go on: they belong to the organization, and one that stopped
would stop unnoticed (decided 2026-12-26). Their replies say it instead, in
``author_lost_access``, until somebody who may change them saves them again (E1374).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

if TYPE_CHECKING:
    from app.core.dependencies import CurrentUser


async def author_principal(
    db: AsyncSession, author: UUID, organization_id: UUID
) -> CurrentUser | None:
    """The author as they could sign in now, with the grants and rights they have now;
    None for one who is gone, inactive, or no longer of ``organization_id`` (or whose
    organization is closed). A super administrator belongs to every organization.

    Read in ``db``: a pooled session of the API's, in a worker's fresh event loop,
    failed, and the failure read as a denial paused rules that were fine. A read that
    fails here raises."""
    from app.core.dependencies import CurrentUser, _load_user_permissions, is_unscoped_superuser
    from app.core.organization_access import organization_state_admits
    from app.models.core import User

    user = (
        await db.execute(
            select(User)
            .options(selectinload(User.organization), selectinload(User.site_access))
            .where(User.id == author, User.deleted_at.is_(None))
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if (
        user is None
        or not user.is_active
        or (user.organization_id != organization_id and not is_unscoped_superuser(user))
        or not organization_state_admits(user, user.organization)
    ):
        return None
    grants = list(user.site_access or [])
    return CurrentUser(
        user,
        await _load_user_permissions(user),
        accessible_site_ids={grant.site_id for grant in grants},
        site_access_levels={grant.site_id: grant.access_level for grant in grants},
    )


async def mark_lost_authors(
    db: AsyncSession,
    rows: Iterable[Any],
    permission: str,
    reaches: Callable[[CurrentUser, Any], Awaitable[bool]],
) -> None:
    """Set ``author_lost_access`` of each row, for its reply: whether its author (who
    saved it last, else who made it) can no longer change it. That takes ``permission``
    and ``reaches``, the page's own rule for the sites. A row without a known author (an
    import, sample data) has not lost one. One lookup per author."""
    authors: dict[Any, CurrentUser | None] = {}
    for row in rows:
        author = row.updated_by or row.created_by
        if author is None:
            row.author_lost_access = False
            continue
        key = (author, row.organization_id)
        if key not in authors:
            authors[key] = await author_principal(db, author, row.organization_id)
        principal = authors[key]
        row.author_lost_access = (
            principal is None
            or not principal.has_permission(permission)
            or not await reaches(principal, row)
        )
