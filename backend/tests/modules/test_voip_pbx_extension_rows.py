# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The PBX's extensions as FreeSDN shows them: the rows follow the PBX, and the dashboard
counts the ones FreePBX's hints call reachable.

Found on the 27.01 lab (2026-12-09): FreeSDN listed extensions 7901, 7913, 7920 and 7921
for the lab PBX, which had only 7920. The sync only ever upserted: an extension deleted
on the PBX, through FreeSDN's own staged delete too, kept its row, the dashboard counted
four, and the line-2 test took the stale 7921 for a real one (FreePBX then refused its
secret read). The dashboard's ``online_extensions`` was a hard-coded 0 with 7920
registered.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.freepbx.ami_client import AMIMessage
from app.modules.voip.service import (
    VoIPService,
    _online_extension_count,
    _whole_extension_list,
)


def _state(exten: str, status: str, context: str = "ext-local") -> AMIMessage:
    return AMIMessage(
        headers={"Event": "ExtensionStatus", "Exten": exten, "Context": context, "Status": status}
    )


def test_registered_extensions_count_as_online() -> None:
    states = [
        _state("7920", "0"),  # idle: registered
        _state("7921", "4"),  # unavailable: not registered
        _state("7922", "8"),  # ringing
        _state("7923", "-1"),  # no hint
        _state("7990", "0"),  # not one of the PBX's extensions in FreeSDN
        _state("7924", "0", context="ext-queues"),
    ]
    known = {"7920", "7921", "7922", "7923", "7924"}
    assert _online_extension_count(states, known) == 2


def test_nothing_known_is_nothing_online() -> None:
    assert _online_extension_count([_state("7920", "0")], set()) == 0


@pytest.mark.parametrize(
    ("adapter", "whole"),
    [
        (SimpleNamespace(rest=SimpleNamespace(api_available=True)), True),
        (SimpleNamespace(rest=SimpleNamespace(api_available=False)), False),
        (SimpleNamespace(), False),
    ],
)
def test_only_the_rest_list_is_the_whole_list(adapter: Any, whole: bool) -> None:
    assert _whole_extension_list(adapter) is whole


def _row(number: str) -> SimpleNamespace:
    return SimpleNamespace(
        extension_number=number,
        display_name=number,
        caller_id_name=None,
        caller_id_number=None,
        voicemail_enabled=True,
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


async def test_the_whole_list_retires_what_the_pbx_no_longer_has() -> None:
    gone, kept = _row("7921"), _row("7920")
    svc = _service([gone, kept])
    count = await svc._upsert_extension_rows(
        uuid4(), [{"extension": "7920", "name": "desk"}], prune=True
    )
    assert count == 1
    assert gone.deleted_at is not None and kept.deleted_at is None
    assert kept.display_name == "desk"


async def test_without_the_whole_list_nothing_is_retired() -> None:
    gone = _row("7921")
    svc = _service([gone])
    await svc._upsert_extension_rows(uuid4(), [{"extension": "7920"}])
    assert gone.deleted_at is None


async def test_an_empty_list_retires_nothing_even_when_whole() -> None:
    gone = _row("7921")
    svc = _service([gone])
    await svc._upsert_extension_rows(uuid4(), [], prune=True)
    assert gone.deleted_at is None


async def test_voicemail_follows_the_pbx_when_its_row_says() -> None:
    """SORT E101: the sync's default of on marked every extension read over FreePBX's
    API application as having voicemail."""
    off, on = _row("7920"), _row("7921")
    on.voicemail_enabled = False
    svc = _service([off, on])
    await svc._upsert_extension_rows(
        uuid4(),
        [
            {"extension": "7920", "voicemail_enabled": False},
            {"extension": "7921", "voicemail_enabled": True},
        ],
    )
    assert off.voicemail_enabled is False and on.voicemail_enabled is True


async def test_a_pbx_row_without_voicemail_keeps_the_stored_value() -> None:
    stored = _row("7920")
    stored.voicemail_enabled = False
    svc = _service([stored])
    await svc._upsert_extension_rows(uuid4(), [{"extension": "7920", "name": "desk"}])
    assert stored.voicemail_enabled is False and stored.display_name == "desk"


@pytest.mark.parametrize(
    ("on_the_pbx", "name", "number"),
    [
        ('"Front Desk" <5550107920>', "Front Desk", "5550107920"),
        ("<5550107920>", None, "5550107920"),
        ("5550107920", None, "5550107920"),
        ("", None, None),
        ("hidden", None, None),
        ('"Front Desk" <555010792055501079205550107920>', None, None),
    ],
)
async def test_the_outbound_caller_id_is_read_as_name_and_number(on_the_pbx, name, number) -> None:
    """E439: the whole value went into the number's 20 characters. A PBX that has none
    clears the stored one: an update of one half sent the old other half back."""
    stored = _row("7920")
    stored.caller_id_name, stored.caller_id_number = "Old", "100"
    svc = _service([stored])

    await svc._upsert_extension_rows(
        uuid4(),
        [{"extension": n, "name": "desk", "outboundcid": on_the_pbx} for n in ("7920", "7921")],
    )

    for row in (stored, *svc.db.added):
        assert (row.caller_id_name, row.caller_id_number) == (name, number)
        assert row.settings["outboundcid"] == on_the_pbx


async def test_a_pbx_row_without_a_caller_id_keeps_the_stored_one() -> None:
    stored = _row("7920")
    stored.caller_id_name, stored.caller_id_number = "Desk", "100"
    svc = _service([stored])
    await svc._upsert_extension_rows(uuid4(), [{"extension": "7920", "name": "desk"}])
    assert (stored.caller_id_name, stored.caller_id_number) == ("Desk", "100")
