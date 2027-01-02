# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One box, one spelling of its address (G10-19).

FreeSDN knows a box by its configured address: the device's turn
(:mod:`app.core.device_slot`) and the tunnel hold
(:func:`app.services.vpn_orchestration.side_identity`) are keyed on it, so two
records of one box spelled alike take one turn and hold each other. A hostname and
the address it resolves to are two spellings those keys cannot tell apart: two
records saved that way could write to the box at once, and an unsettled tunnel write
through one did not hold the other. So a controller or a
gateway is refused at save when its address reaches a box another record reaches
under another spelling.

Names are resolved once, at save, each within a few seconds. A name saved that does
not resolve then is refused: taken as it was spelled, it passed, and the box it
resolved to later could be another record's (project decision 2026-12-19, SORT row 46).
A name pointed later at another record's box is not seen.

Saves are checked one at a time: a save takes this check's lock before it reads the
other records and keeps it until its own record is committed, so two saves of one box
under two spellings made at the same moment cannot both pass.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Iterable
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.device_slot import normalize_host
from app.core.http_client import overlay_resolves

#: How long a save waits for one name to resolve (names resolve side by side).
RESOLVE_SECONDS = 3.0

#: The advisory-lock space of this check (two-key form, key 0); the spaces of
#: :mod:`app.core.controller_reach` are 1179796801 and 1179796802.
LOCK_SPACE = 1179796803

#: How long a save waits for another save's check and commit before it is refused.
LOCK_WAIT_SECONDS = 15.0
_LOCK_POLL_SECONDS = 0.1


async def _take_turn(db: AsyncSession) -> None:
    """Hold this check's lock until ``db``'s transaction ends (503 after
    :data:`LOCK_WAIT_SECONDS`).

    The lock is tried rather than waited for in the database: a save may already hold
    a row lock the holder needs next (a gateway save locks its organization and site
    before this check, a controller create locks its organization after it). A wait
    in the database would be a deadlock that fails one save with an error; a save
    that tries gives up after the wait, and the holder goes on.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + LOCK_WAIT_SECONDS
    while True:
        taken = await db.execute(
            text("SELECT pg_try_advisory_xact_lock(:space, 0)"), {"space": LOCK_SPACE}
        )
        if taken.scalar():
            return
        if loop.time() >= deadline:
            raise HTTPException(
                status_code=503,
                detail="Another controller or gateway is being saved. Try again in a moment.",
            )
        await asyncio.sleep(_LOCK_POLL_SECONDS)


def _is_address(spelling: str) -> bool:
    try:
        ipaddress.ip_address(spelling)
    except ValueError:
        return False
    return True


async def _lookup(name: str) -> list[str]:
    """What ``name`` resolves to."""
    infos = await asyncio.get_running_loop().getaddrinfo(name, None, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


async def _addresses(spelling: str) -> frozenset[str]:
    """The addresses ``spelling`` (a host as :func:`normalize_host` spells it) reaches:
    itself when it is an address, what it resolves to when it is a name, nothing when
    it does not resolve in time."""
    if _is_address(spelling):
        return frozenset({spelling})
    try:
        found = await asyncio.wait_for(_lookup(spelling), RESOLVE_SECONDS)
    except (OSError, UnicodeError, TimeoutError):
        return frozenset()
    return frozenset(address for address in map(normalize_host, found) if address)


async def _other_records(db: AsyncSession, saving: UUID | None) -> list[tuple[str, Any]]:
    """Every other controller and gateway that reaches a box by its address: its
    spelling and its organization. ``saving`` (the record being edited, and the
    paired controller of a gateway, which shares its id) is left out, and so is a
    cloud-hosted controller: it is keyed by its own record
    (:func:`app.core.device_slot.controller_slot_key`)."""
    from app.models.core import Controller, Site
    from app.modules.firewall.models import GatewayConnection

    leave_out = [] if saving is None else [Controller.id != saving]
    controllers = await db.execute(
        select(Controller.host, Controller.config, Site.organization_id)
        .outerjoin(Site, Site.id == Controller.site_id)
        .where(Controller.deleted_at.is_(None), *leave_out)
    )
    records: list[tuple[str, Any]] = []
    for host, config, org in controllers.all():
        if isinstance(config, dict) and config.get("connection_mode") == "cloud":
            continue
        if spelling := normalize_host(host):
            records.append((spelling, org))
    leave_out = [] if saving is None else [GatewayConnection.id != saving]
    gateways = await db.execute(
        select(GatewayConnection.host, GatewayConnection.org_id).where(
            GatewayConnection.deleted_at.is_(None), *leave_out
        )
    )
    for host, org in gateways.all():
        if spelling := normalize_host(host):
            records.append((spelling, org))
    return records


async def refuse_another_spelling(
    db: AsyncSession,
    host: str | None,
    *,
    org_id: Any,
    saving: UUID | None = None,
    addresses: Iterable[str] | None = None,
) -> None:
    """Refuse (409) a controller or gateway saved at ``host`` for ``org_id`` when
    another record reaches the same box under another spelling of its address (a
    hostname and its address), and (422) one saved by a name that does not resolve
    now. Records spelled alike are one box already and pass.
    The other spelling is named only to its own organization. A host that holds a login
    is refused (422) first, without repeating it: an import has no other check of it.

    ``addresses``: what the host resolves to, for a caller that has looked it up.

    The check's lock is held until the caller's transaction ends, so the caller must
    save its record in the same transaction."""
    spelling = normalize_host(host)
    if spelling is None:
        return
    if "@" in str(host):
        raise HTTPException(
            status_code=422,
            detail="Enter the host without a login; the login has its own fields.",
        )
    # Resolved before the turn is taken: no other save waits on this name.
    waited = ""
    if addresses is None:
        mine = await _addresses(spelling)
        waited = f" (FreeSDN waited {RESOLVE_SECONDS:g} seconds)"
    else:
        mine = frozenset(address for address in map(normalize_host, addresses) if address)
    # Only the overlay knows a name of its own (*.ts.net); its proxy looks it up (E1129).
    # Whether another record is the same box cannot be told by it: the turn is taken, and
    # the same spelling still counts as one box.
    if not mine and not overlay_resolves(spelling):
        raise HTTPException(
            status_code=422,
            detail=(
                f"{host} does not resolve to an address{waited}. Try again, or save it with "
                "its IP address."
            ),
        )
    await _take_turn(db)
    others = [(other, org) for other, org in await _other_records(db, saving) if other != spelling]
    if not others:
        return
    spellings = sorted({other for other, _org in others})
    reached = dict(
        zip(spellings, await asyncio.gather(*(_addresses(s) for s in spellings)), strict=True)
    )
    clashes = [(other, org) for other, org in others if mine & reached[other]]
    if not clashes:
        return
    named = sorted(other for other, org in clashes if org == org_id)
    if named:
        detail = (
            f"{host} reaches the same box as {named[0]}, the address another controller "
            f"or gateway is saved with. Save it as {named[0]}, so FreeSDN takes both for "
            "one box (one turn, one tunnel hold)."
        )
    else:
        detail = (
            f"{host} reaches the same box as another controller or gateway, saved under "
            "another spelling of its address. Use one spelling for both, so FreeSDN takes "
            "them for one box."
        )
    raise HTTPException(status_code=409, detail=detail)
