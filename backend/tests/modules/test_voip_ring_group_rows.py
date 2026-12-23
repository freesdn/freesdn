# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The PBX's ring groups as FreeSDN shows them follow the PBX (SORT E97).

FreePBX's API application (GraphQL ``fetchAllRingGroups``) names a group's number,
members and ring time ``groupNumber``, ``groupList`` and ``groupTime``, and gives ``id``
as a relay id (base64 of ``ringgroup:7961``; lab FreePBX 17, recorded). The sync read
only the web grid's ``grpnum``, ``grplist`` and ``grptime``: a GraphQL sync stored the
relay id as the number, no members and a ring time of 20, and a group removed on the PBX
kept its row.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from app.modules.voip.service import VoIPService

#: A row as the recorded ``fetchAllRingGroups`` answers it.
GRAPHQL_ROW = {
    "id": "cmluZ2dyb3VwOjc5NjE=",
    "groupNumber": 7961,
    "description": "front desk",
    "groupList": "7912-7913",
    "groupTime": 35,
    "strategy": "hunt",
}


def _row(number: str) -> SimpleNamespace:
    return SimpleNamespace(
        group_number=number,
        name=number,
        ring_strategy="ringall",
        ring_time=20,
        members=[],
        settings={},
        deleted_at=None,
    )


class _DB:
    def __init__(self, rows: list[SimpleNamespace]) -> None:
        self.rows = rows
        self.added: list[Any] = []

    async def execute(self, *_a: Any, **_k: Any) -> Any:
        rows = self.rows
        return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: list(rows)))

    def add(self, row: Any) -> None:
        self.added.append(row)


def _service(rows: list[SimpleNamespace]) -> VoIPService:
    svc = VoIPService.__new__(VoIPService)
    svc.db = _DB(rows)
    return svc


async def test_a_graphql_group_keeps_its_number_members_and_ring_time() -> None:
    svc = _service([])

    assert await svc._upsert_ring_group_rows(uuid4(), [dict(GRAPHQL_ROW)]) == 1

    (made,) = svc.db.added
    assert made.group_number == "7961"
    assert made.members == ["7912", "7913"]
    assert (made.ring_time, made.ring_strategy, made.name) == (35, "hunt", "front desk")


async def test_a_graphql_sync_updates_the_row_it_made_before() -> None:
    known = _row("7961")
    svc = _service([known])

    await svc._upsert_ring_group_rows(uuid4(), [dict(GRAPHQL_ROW)])

    assert svc.db.added == []
    assert known.members == ["7912", "7913"] and known.ring_time == 35


async def test_the_description_follows_the_pbx() -> None:
    """E439: the sync filled only the name, so the edit form started blank."""
    known = _row("7961")
    known.description = "old"
    svc = _service([known])

    await svc._upsert_ring_group_rows(
        uuid4(), [dict(GRAPHQL_ROW), {**GRAPHQL_ROW, "groupNumber": 7962}]
    )
    (made,) = svc.db.added
    assert (known.description, made.description) == ("front desk", "front desk")

    await svc._upsert_ring_group_rows(uuid4(), [{**GRAPHQL_ROW, "description": ""}])
    assert (known.description, known.name) == (None, "Ring Group 7961")


async def test_the_web_grid_names_still_read() -> None:
    svc = _service([])

    await svc._upsert_ring_group_rows(
        uuid4(), [{"grpnum": "600", "description": "sales", "grplist": "101-102", "grptime": 15}]
    )

    (made,) = svc.db.added
    assert (made.group_number, made.members, made.ring_time) == ("600", ["101", "102"], 15)


async def test_a_group_the_pbx_no_longer_lists_is_retired() -> None:
    gone, kept = _row("600"), _row("7961")
    svc = _service([gone, kept])

    await svc._upsert_ring_group_rows(uuid4(), [dict(GRAPHQL_ROW)])

    assert gone.deleted_at is not None and kept.deleted_at is None


async def test_a_relay_id_alone_is_no_group_number() -> None:
    """The row a GraphQL sync once stored under the relay id is retired, not refreshed."""
    stale = _row("cmluZ2dyb3VwOjc5NjE=")
    svc = _service([stale])

    await svc._upsert_ring_group_rows(uuid4(), [dict(GRAPHQL_ROW)])

    assert stale.deleted_at is not None
    assert [r.group_number for r in svc.db.added] == ["7961"]


async def test_an_empty_list_retires_nothing() -> None:
    kept = _row("600")
    svc = _service([kept])

    assert await svc._upsert_ring_group_rows(uuid4(), []) == 0
    assert kept.deleted_at is None
