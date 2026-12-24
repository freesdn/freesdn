# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A person's open realtime sockets follow a change of their access once it is committed.

A socket is checked when it opens and every five minutes from then on. So one whose
session had ended (signed out everywhere, a new password, a disabled account) went on
receiving events for up to that long, and so did one of a person whose site was taken
away (E1086). The rows say when access changes, whichever route or service writes them.
The check every five minutes stays the second guard: for a change made with a bulk
statement, and for a process that Valkey did not reach.

A camera feed that runs is told too, also of a changed camera grant (the cameras module
notes those), and asks whether the sign-in goes on and the camera may still be watched.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session, object_session

from app.models.core import User, UserSession, UserSiteAccess

logger = logging.getLogger(__name__)

_CHANGED = "access_changed_users"

#: The checks under way: a task no one refers to can be collected before it ends.
_CHECKS: set[asyncio.Task[None]] = set()


def note_access_change(row: Any, user_id: Any) -> None:
    """Have this person's access checked once the change of ``row`` is committed."""
    session = object_session(row)
    if session is not None:
        session.info.setdefault(_CHANGED, set()).add(str(user_id))


def _changed(row: Any, *columns: str) -> bool:
    attributes = inspect(row).attrs
    return any(attributes[column].history.has_changes() for column in columns)


@event.listens_for(User, "after_update")
def _account_changed(_mapper: Any, _connection: Any, user: User) -> None:
    if _changed(user, "token_version", "is_active", "deleted_at"):
        note_access_change(user, user.id)


@event.listens_for(UserSession, "after_update")
def _sign_in_changed(_mapper: Any, _connection: Any, sign_in: UserSession) -> None:
    if _changed(sign_in, "revoked_at"):
        note_access_change(sign_in, sign_in.user_id)


@event.listens_for(UserSiteAccess, "after_insert")
@event.listens_for(UserSiteAccess, "after_update")
@event.listens_for(UserSiteAccess, "after_delete")
def _sites_changed(_mapper: Any, _connection: Any, grant: UserSiteAccess) -> None:
    note_access_change(grant, grant.user_id)


@event.listens_for(Session, "after_commit")
def _committed(session: Session) -> None:
    """Start the checks in the background: neither a slow socket nor Valkey holds up or
    fails the request that made the change. Not at a savepoint's end, before which no
    other connection sees the change. One rolled back costs a check that finds nothing."""
    if _CHANGED not in session.info or session.in_nested_transaction():
        return
    users = session.info.pop(_CHANGED)
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return  # a script without an event loop, and so without sockets
    for user_id in users:
        task = loop.create_task(_check(user_id))
        _CHECKS.add(task)
        task.add_done_callback(_CHECKS.discard)


async def _check(user_id: str) -> None:
    try:
        from app.api.v1.endpoints.websocket import manager

        await manager.recheck_user(user_id)
    except Exception:
        logger.warning("Could not check the realtime sockets of user %s", user_id, exc_info=True)
