# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The notice about an account that waits until an administrator activates it."""

from __future__ import annotations

import logging

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.tenancy import tenant_filter
from app.models.core import User
from app.models.notification import InAppNotification
from app.services.notification import NotificationCategory, NotificationService

logger = logging.getLogger(__name__)


async def announce_waiting_account(
    session: AsyncSession, user: User, *, returned: bool = False
) -> None:
    """Tell the administrators who can activate the account, best effort.

    Nothing did, so a person waited until an administrator happened to open the user list.
    An administrator has one unread notice at most: anybody can register, many times over.

    ``returned``: the person had an account that was deleted, and signed in by SSO again.
    """
    kind = "account_returned" if returned else "account_registered"
    title = "A registered account waits for activation"
    body = (
        "Somebody registered an account. It cannot sign in until an "
        "administrator activates it on the Users page."
    )
    if returned:
        title = "A deleted account waits for activation"
        body = (
            "Somebody whose account was deleted signed in through single sign-on again. The new "
            "account cannot sign in until an administrator activates it on the Users page."
        )
    unread = select(InAppNotification.id).where(
        InAppNotification.user_id == User.id,
        InAppNotification.data["kind"].astext == kind,
        InAppNotification.read.is_(False),
        InAppNotification.dismissed.is_(False),
    )
    administrators = await session.scalars(
        select(User.id).where(
            User.is_active.is_(True),
            User.deleted_at.is_(None),
            or_(
                User.role == "super_admin",
                and_(User.role == "org_admin", tenant_filter(User, user)),
            ),
            ~unread.exists(),
        )
    )
    for administrator in administrators.all():
        try:
            async with session.begin_nested():
                await NotificationService(session).create_in_app(
                    user_id=administrator,
                    title=title,
                    body=body,
                    category=NotificationCategory.USER,
                    action_url="/users",
                    data={"kind": kind},
                    commit=False,
                )
        except Exception as exc:
            logger.warning("Registration notice not written (%s)", type(exc).__name__)
