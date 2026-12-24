# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Per-user site-grant authorization primitives
======================================================

The hybrid site-scoping model lives on ``CurrentUser``
(``is_site_limited`` / ``accessible_site_ids`` / ``can_access_site``), but it
was enforced inconsistently — most module routes checked only
``Site.organization_id == org`` and never the per-user grant. A security review (003/004/005/006/017) found a site-limited user could therefore read
or operate resources in sibling sites of the same org.

These two helpers make the enforcement a single, consistent primitive:

- :func:`assert_can_access_site` — single-resource (GET / mutate by id): call it
  AFTER the existing org-ownership check, with the resource's ``site_id``.
- :func:`site_scope_filter` — list / collection queries: AND the returned
  predicate into the query so a site-limited user only sees granted sites.

Both are no-ops for super_admin / org_admin and for users with zero grants
(backwards-compatible), matching ``CurrentUser.can_access_site`` semantics
exactly. A ``None`` site_id (org-level resource with no site) is allowed —
site-limiting does not apply.

A grant has a level (``read``, ``write``, ``admin``). :func:`assert_can_access_site`
asked only whether the site was granted, so a ``read`` grant let its holder change
whatever a route reached through it (S3, from the full-project security review): in
a request that changes something the grant must also let its holder do it there: the
auth dependency records the level a request needs (``request_need_var``: ``read`` for
GET, HEAD and OPTIONS, ``write`` otherwise, a DELETE of a setting included). A route that
changes nothing through a POST (a preflight, a test, a validation) says so
(``changes_nothing``); one that removes a record (a device, a controller, a camera, an
NVR) says so (``removes_a_record``: ``admin``); one that changes a site's own settings
asks for ``need="admin"``. :func:`can_reach_site` is the same test as a boolean, for the
routes that check a grant themselves.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import true

if TYPE_CHECKING:
    from app.core.dependencies import CurrentUser

logger = logging.getLogger(__name__)


#: A grant's level a change needs, as the permission ``site_level_allows`` weighs.
_NEEDS = {"read": "site:read", "write": "site:write", "admin": "site:admin"}

READ_ONLY_SITE = "Your access to this site is read-only: changes are refused."
NO_SITE_ADMIN = "Your access to this site does not include this change."


def assert_can_access_site(
    current_user: CurrentUser | Any,
    site_id: UUID | None,
    *,
    detail: str = "Not found",
    need: str | None = None,
) -> None:
    """Raise 404 if a site-limited caller may not access ``site_id``, and 403 if its
    grant there does not reach what the request needs.

    No-op for super_admin / org_admin and grant-less users (they pass
    ``can_access_site``), and for a ``None`` site_id (org-level resource).
    Uses a 404 shape — not 403 — to avoid an existence oracle, matching the
    pre-existing ``_check_site_access`` convention in sites.py; a site the caller
    sees and may not change is a 403 (it already knows the site).

    ``need``: ``read``, ``write`` or ``admin``; by default what the request needs
    (``request_need_var``; S3).
    """
    if site_id is None:
        return
    if not current_user.can_access_site(site_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail)
    level = need or request_need_var.get()
    if not _level_allows(current_user, site_id, level):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=READ_ONLY_SITE if level == "write" else NO_SITE_ADMIN,
        )


def _level_allows(current_user: CurrentUser | Any, site_id: UUID, level: str) -> bool:
    if level == "read":
        return True
    allows = getattr(current_user, "site_level_allows", None)
    return allows is not None and bool(allows(_NEEDS[level], site_id))


def can_reach_site(current_user: CurrentUser | Any, site_id: UUID | None) -> bool:
    """Whether ``current_user`` may reach ``site_id`` in this request: it sees the site
    (``can_access_site``), and its grant there allows what the request needs
    (``request_need_var``). For the routes that check a grant themselves and answer
    with their own error; a ``None`` site (an organization-level resource) passes."""
    if site_id is None:
        return True
    return bool(current_user.can_access_site(site_id)) and _level_allows(
        current_user, site_id, request_need_var.get()
    )


def site_scope_filter(current_user: CurrentUser | Any, site_id_column: Any) -> Any:
    """Return a SQLAlchemy predicate scoping a list query to granted sites.

    ``true()`` (no-op) for non-site-limited users; ``site_id_column IN
    (accessible_site_ids)`` for site-limited users. Fail-closed (empty IN) in
    the shouldn't-happen case of a site-limited user with no grants.

    AND this into the WHERE clause of any collection query that returns
    site-scoped rows.
    """
    if not getattr(current_user, "is_site_limited", False):
        return true()
    ids = list(current_user.accessible_site_ids or [])
    return site_id_column.in_(ids) if ids else site_id_column.in_([])


# ─────────────────────────────────────────────────────────────────────────────
# Request-scoped current user (chokepoint enforcement)
# ─────────────────────────────────────────────────────────────────────────────
# Set once per request by the auth dependency (``get_current_active_user``), so
# deep, fan-out call chains — notably the Omada adapter ``_resolve_site_context``
# resolver, shared by ~12 sibling service modules — can enforce the per-user
# site grant at a single chokepoint WITHOUT threading ``current_user`` through
# every service signature. Request-local (same pattern as ``request_id_var``):
# FastAPI resolves the dependency inside the per-request task context, so the
# value never leaks across requests. Falls back to no-op when unset (system /
# background context) — the org-scope check upstream still applies.
from contextvars import ContextVar  # noqa: E402

current_user_var: ContextVar[Any | None] = ContextVar("freesdn_current_user", default=None)

#: The grant level the request needs at a site it reaches (``read``, ``write``,
#: ``admin``), set with ``current_user_var`` by the auth dependency
#: (:func:`level_for_method`): :func:`assert_can_access_site` and
#: :func:`can_reach_site` hold a grant to it. ``read`` outside a request (system and
#: background context), as ``current_user_var`` is unset there.
request_need_var: ContextVar[str] = ContextVar("freesdn_request_need", default="read")

#: The methods that change nothing.
READING_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def level_for_method(method: str) -> str:
    """The grant level a request of ``method`` needs: ``read`` for a method that changes
    nothing, else ``write``. A DELETE is a ``write`` too: removing a setting on a device
    (a VLAN, a rule, a schedule) stays a write (26.11.3). A route that removes a record
    (a device, a controller, a camera, an NVR) says so (``removes_a_record``) and
    needs an ``admin`` grant (S3)."""
    verb = method.upper()
    if verb in READING_METHODS:
        return "read"
    return "write"


def assert_site_access_for_request(
    site_id: UUID | None,
    *,
    detail: str = "Not found",
    current_user: CurrentUser | Any | None = None,
) -> None:
    """Chokepoint guard: enforce the per-user site grant using the explicit
    ``current_user`` if supplied, else the request-scoped ``current_user_var``.
    No-op if neither is available (org-scoping still applies upstream)."""
    user = current_user if current_user is not None else current_user_var.get()
    if user is not None:
        assert_can_access_site(user, site_id, detail=detail)


def assert_site_write_for_request(site_id: UUID | None, permission: str = "device:write") -> None:
    """Refuse a device write on a site where the request's user holds a read-only grant.

    ``permission="device:delete"`` is for removing a record (a phone, a PBX):
    a ``write`` grant reserves that for an ``admin`` grant (found in review of
    26.11.3). Removing a configuration item on a device stays a write.

    Before 26.11.3, ``assert_site_access_for_request`` only asked whether the user
    may see the site, so a ``UserSiteAccess.access_level="read"`` grant still let its
    holder stage and apply writes there (since S3 it also holds the grant to the level
    the request needs). The endpoint has already required the
    feature's own role permission, so only the site ceiling is evaluated. No-op
    without a request user (system context) or without a site.
    """
    user = current_user_var.get()
    if user is None or site_id is None:
        return
    if not user.site_level_allows(permission, site_id):
        detail = (
            "Your access to this site does not include deleting."
            if permission.endswith(":delete")
            else "Your access to this site is read-only: device changes are refused."
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


UNSAVED_PROBE_READ_ONLY = (
    "Your access is read-only on every site: testing an address no saved record names "
    "needs a write grant on a site."
)


ORG_WIDE_CHANGE_READ_ONLY = (
    "Your access is read-only on every site: changing the appliance's own VPN needs a "
    "write grant on a site."
)


def _need_a_write_grant_somewhere(current_user: CurrentUser | Any, detail: str) -> None:
    sites = reachable_site_ids(current_user, need="write")
    if sites is not None and not sites:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


def assert_can_change_org_wide(current_user: CurrentUser | Any) -> None:
    """Refuse a change to the appliance's own VPN (its connections and its Tailscale
    login) to a site-limited caller whose grants only read. Those records belong to no
    site, so no site check ever tests the request's write level, and a connection or
    login server names an address the appliance then contacts (S3, b3).
    The bar is the one ``assert_can_probe_unsaved`` sets."""
    _need_a_write_grant_somewhere(current_user, ORG_WIDE_CHANGE_READ_ONLY)


def assert_can_probe_unsaved(current_user: CurrentUser | Any) -> None:
    """Refuse a test or probe of an address no saved record names (a gateway, phone,
    PBX, NVR or controller about to be added, its channels or sites, discovery
    credentials typed in, a discovery or camera scan) to a site-limited caller whose
    grants only read: there is no site to check, and the appliance would contact an
    address of the caller's choosing (S3, b3 rounds 3 and 4). A
    write grant on a site may add a record at any address there, so it may test one
    first; an unrestricted caller passes."""
    _need_a_write_grant_somewhere(current_user, UNSAVED_PROBE_READ_ONLY)


def reachable_site_ids(
    current_user: CurrentUser | Any | None = None, *, need: str | None = None
) -> set[UUID] | None:
    """The sites a site-limited caller may reach in this request: those its grant
    allows at the level the request needs (``need``, else ``request_need_var``: every
    granted site for a read, the write and admin grants for a write, the admin grants
    for removing a record). ``None`` when the caller is not site-limited (or there is
    none). A route whose method does not tell its level (one POST running reads and
    writes) passes ``need``.

    Every per-request site list a service filters by comes from here, so a read grant
    sees its site and changes nothing there (S3-1: access control,
    camera locks, event acknowledgements, camera grants and gateways took the bare
    grant set).
    """
    user = current_user if current_user is not None else current_user_var.get()
    if user is None or not getattr(user, "is_site_limited", False):
        return None
    level = need or request_need_var.get()
    return {
        site_id for site_id in user.accessible_site_ids or () if _level_allows(user, site_id, level)
    }


def own_site_levels(
    current_user: CurrentUser | Any,
) -> dict[UUID, Literal["read", "write", "admin"]] | None:
    """The highest level each grant of a site-limited caller allows, for the pages, by the
    same rule the requests are judged by. ``None`` when the caller is not site-limited."""
    if not current_user.is_site_limited:
        return None
    levels: dict[UUID, Literal["read", "write", "admin"]] = {}
    for site_id in current_user.accessible_site_ids:
        if _level_allows(current_user, site_id, "admin"):
            levels[site_id] = "admin"
        elif _level_allows(current_user, site_id, "write"):
            levels[site_id] = "write"
        else:
            levels[site_id] = "read"
    return levels


def site_ids_for_request(current_user: CurrentUser | Any | None = None) -> Any:
    """The request's site list for subquery filtering (:func:`reachable_site_ids`),
    or ``None`` when unrestricted / unavailable."""
    return reachable_site_ids(current_user)


async def resolve_actor_site_grants(
    db: Any, actor_id: UUID | None, *, need: str = "read"
) -> set[UUID] | None:
    """Site grants for a STORED actor id, or ``None`` for unrestricted.

    ``need`` is what the operation does at a site, as in :func:`reachable_site_ids`: a
    read grant let its holder's rule or connection change the site, which the same
    operation through the API refused (E956). An author whose grants all only read gets
    an EMPTY set for a write, which every reader of the set takes as no site at all.
    Never turn it into ``None``: that is every site.

    The request-scoped helpers above take a ``CurrentUser``, which only exists
    while a request is in flight. Event-driven paths -- a Fabric Connection
    firing on an event, an automation rule running on a schedule -- have no
    live principal, only the ``actor_id`` recorded when the rule or connection
    was authored. They therefore built an ``OperationContext`` with
    ``accessible_site_ids=None``, which that field documents as
    "unrestricted": a site-limited author's automation could act on any site in
    the org, even though the same operation through the API could not.

    Returns ``None`` (unrestricted) rather than an empty set for a
    super_admin / org_admin and for an actor with no grants at all, matching
    ``CurrentUser.is_site_limited`` exactly -- the hybrid model in
    FSDN-SEC-006, where zero grants means unrestricted, not denied. Returning
    an empty set for those would be fail-CLOSED and would silently break every
    existing automation rule, which is a different outage rather than a fix.

    A missing, inactive or deleted actor row, or an unsuccessful lookup, raises
    ``PermissionError``. A preceding permission check cannot make a later grant
    lookup failure safe: returning ``None`` would remove the author's site
    restrictions. No operation may run on the strength of that fallback.

    A missing actor id remains neutral only for explicitly permission-free
    native operations. Protected operations must reject it at their permission
    gate. Successfully resolved administrators and users with no grants retain
    the existing hybrid-model behavior described above.
    """
    if actor_id is None:
        return None
    try:
        from sqlalchemy import select
        from sqlalchemy.orm import selectinload

        from app.models.core import User

        result = await db.execute(
            select(User)
            .options(selectinload(User.site_access))
            .where(User.id == actor_id, User.deleted_at.is_(None), User.is_active.is_(True))
        )
        user = result.scalar_one_or_none()
        if user is None or not user.is_active or user.deleted_at is not None:
            raise PermissionError("Author is unavailable for site authorization")
        # Mirrors CurrentUser.is_org_admin / is_superuser.
        if (user.role or "") in ("super_admin", "admin", "org_admin"):
            return None
        levels = {
            sa.site_id: getattr(sa, "access_level", None)
            for sa in (user.site_access or [])
            if sa.site_id
        }
        if not levels:
            return None
        # The levels are judged where a request's are.
        from app.core.dependencies import CurrentUser

        author = CurrentUser(user, [], accessible_site_ids=set(levels), site_access_levels=levels)
        return reachable_site_ids(author, need=need)
    except Exception:
        logger.warning(
            "Could not verify site grants for actor %s; refusing operation",
            actor_id,
        )
        # Do not expose database/client exception details through caller logs
        # or stored execution errors.
        raise PermissionError("Site authorization denied or unavailable") from None
