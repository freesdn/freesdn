# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN's own extension names reach FreePBX (12-21).

``POST/PATCH /voip/pbx/{id}/extensions`` take ExtensionCreate / ExtensionUpdate
(display_name, caller_id_name, caller_id_number, voicemail_enabled, voicemail_pin,
password). None of those names matched the GraphQL input, so FreePBX got only the
number while FreeSDN stored the rest as set. The names the lab PBX's schema takes are
``name``, ``outboundCid``, ``vmEnable`` and ``vmPassword``; the recorded lifecycle is in
test_freepbx_write_cassette.py (``extension_settings_lifecycle``).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.adapters.freepbx.exceptions import FreePBXApiError
from app.adapters.freepbx.rest_client import EXT_SECRET_NOT_SETTABLE
from app.modules.voip.schemas import ExtensionCreate
from app.modules.voip.service import _with_stored_caller_id
from tests.adapters.test_freepbx_transport import _oauth_client

API_CREATE = {
    "extension_number": "7921",
    "display_name": "Front Desk",
    "caller_id_name": "Front Desk",
    "caller_id_number": "5550107921",
    "voicemail_enabled": True,
    "voicemail_pin": "4821",
    "password": None,
    "settings": {},
}


async def test_a_create_by_freesdns_names_sends_every_setting():
    client, rec = _oauth_client()
    await client.create_extension("7921", dict(API_CREATE))
    assert len(rec.calls) == 1
    assert rec.last_vars["input"] == {
        "extensionId": "7921",
        "name": "Front Desk",
        "outboundCid": '"Front Desk" <5550107921>',
        "vmEnable": True,
        "vmPassword": "4821",
        "tech": "pjsip",
        "email": "",
    }


async def test_a_create_with_voicemail_on_and_no_pin_is_refused_unsent():
    """addExtension answers success to vmEnable without vmPassword and makes no
    voicemail (lab FreePBX 17, 2026-12-21)."""
    client, rec = _oauth_client()
    with pytest.raises(FreePBXApiError, match="only with a PIN"):
        await client.create_extension("7921", {**API_CREATE, "voicemail_pin": None})
    assert rec.calls == []
    await client.create_extension("7921", {**API_CREATE, "voicemail_enabled": False})
    assert rec.last_vars["input"]["vmEnable"] is False


async def test_a_minimal_create_makes_the_extension_without_voicemail():
    """ExtensionCreate defaults voicemail off: a create naming only the number and the
    name makes exactly that, never a refusal for a PIN nobody chose."""
    client, rec = _oauth_client()
    minimal = ExtensionCreate(extension_number="7921", display_name="Lobby").model_dump()
    await client.create_extension("7921", minimal)
    assert rec.last_vars["input"] == {
        "extensionId": "7921",
        "name": "Lobby",
        "vmEnable": False,
        "tech": "pjsip",
        "email": "",
    }


async def test_voicemail_off_on_an_update_is_its_own_mutation():
    """updateExtension answers success to vmEnable false and keeps voicemail on (lab
    FreePBX 17, 2026-12-21)."""
    client, rec = _oauth_client()
    await client.update_extension("7921", {"display_name": "Lobby", "voicemail_enabled": False})
    (first, first_vars), (second, second_vars) = rec.calls
    assert "updateExtension(input:$input)" in first
    assert first_vars == {"input": {"extensionId": "7921", "name": "Lobby"}}
    assert "disableVoiceMail(input:$input)" in second
    assert second_vars == {"input": {"extensionId": "7921"}}


async def test_voicemail_on_with_a_pin_is_one_enable():
    client, rec = _oauth_client()
    await client.update_extension("7921", {"voicemail_enabled": True, "voicemail_pin": "4821"})
    assert len(rec.calls) == 1
    assert "enableVoiceMail(input:$input)" in rec.last_query
    assert rec.last_vars == {"input": {"extensionId": "7921", "password": "4821"}}


def _voicemail_reads(state: str, calls: list[tuple[str, dict | None]]):
    async def _graphql(query, variables=None, *, operation_name=None, idempotent=False):
        calls.append((query, variables))
        return {"fetchExtension": {"status": True, "user": {"voicemail": state}}}

    return _graphql


async def test_voicemail_on_without_a_pin_leaves_voicemail_that_is_on():
    """enableVoiceMail requires a PIN (lab FreePBX 17, 2026-12-21): voicemail that is on
    already stays as it is, and nothing is written."""
    client, _ = _oauth_client()
    calls: list[tuple[str, dict | None]] = []
    client._graphql = _voicemail_reads("default", calls)  # type: ignore[assignment]
    assert await client.update_extension("7921", {"voicemail_enabled": True}) is None
    assert len(calls) == 1 and "fetchExtension(extensionId: $id)" in calls[0][0]


async def test_voicemail_on_without_a_pin_is_refused_when_it_is_off():
    client, _ = _oauth_client()
    calls: list[tuple[str, dict | None]] = []
    client._graphql = _voicemail_reads("novm", calls)  # type: ignore[assignment]
    change = {"display_name": "Lobby", "voicemail_enabled": True}
    with pytest.raises(FreePBXApiError, match="only with a PIN"):
        await client.update_extension("7921", change)
    assert len(calls) == 1  # the read; the name was not sent either


async def test_a_pin_without_voicemail_on_is_refused_unsent():
    client, rec = _oauth_client()
    for change in (
        {"voicemail_pin": "4821"},
        {"voicemail_enabled": False, "voicemail_pin": "4821"},
    ):
        with pytest.raises(FreePBXApiError, match="send voicemail on with the PIN"):
            await client.update_extension("7921", change)
    assert rec.calls == []


async def test_a_caller_id_number_alone_is_sent_without_a_name():
    client, rec = _oauth_client()
    await client.update_extension("7921", {"caller_id_number": "5550107921"})
    assert rec.last_vars["input"]["outboundCid"] == "<5550107921>"


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"caller_id_name": "Front Desk"}, "send the caller ID number with the name"),
        ({"caller_id_name": 'Front "Desk"', "caller_id_number": "1"}, "cannot hold"),
        ({"caller_id_name": "Desk <2>", "caller_id_number": "1"}, "cannot hold"),
    ],
)
async def test_a_caller_id_freepbx_cannot_hold_is_refused_unsent(change, match):
    client, rec = _oauth_client()
    with pytest.raises(FreePBXApiError, match=match):
        await client.update_extension("7921", change)
    assert rec.calls == []


async def test_freesdns_password_is_refused_unsent_like_extpassword():
    """FreePBX makes the SIP secret and keeps it: a ``password`` is refused, never
    dropped while the create reports success."""
    client, rec = _oauth_client()
    for call in (
        client.create_extension("7921", {**API_CREATE, "password": "sip-s3cret-1"}),
        client.update_extension("7921", {"password": "sip-s3cret-1"}),
    ):
        with pytest.raises(FreePBXApiError) as refused:
            await call
        assert str(refused.value) == EXT_SECRET_NOT_SETTABLE
    assert rec.calls == []


def test_an_update_naming_half_the_caller_id_takes_the_other_half_stored():
    stored = SimpleNamespace(caller_id_name="Front Desk", caller_id_number="5550107921")
    assert _with_stored_caller_id({"caller_id_number": "5550107999"}, stored) == {
        "caller_id_number": "5550107999",
        "caller_id_name": "Front Desk",
    }
    assert _with_stored_caller_id({"caller_id_name": "Lobby"}, stored) == {
        "caller_id_name": "Lobby",
        "caller_id_number": "5550107921",
    }


def test_an_update_naming_both_halves_or_neither_is_left_alone():
    stored = SimpleNamespace(caller_id_name="Front Desk", caller_id_number="5550107921")
    both = {"caller_id_name": "Lobby", "caller_id_number": "5550107999"}
    assert _with_stored_caller_id(both, stored) == both
    assert _with_stored_caller_id({"voicemail_enabled": False}, stored) == {
        "voicemail_enabled": False
    }
    assert _with_stored_caller_id({"caller_id_name": "Lobby"}, None) == {"caller_id_name": "Lobby"}


async def test_the_extension_list_reads_voicemail_on_and_off():
    """SORT E101: the list read only the name, and the sync's default marked every
    extension as having voicemail."""
    client, _ = _oauth_client()
    seen: list[str] = []

    async def _graphql(query, variables=None, *, operation_name=None, idempotent=False):
        seen.append(query)
        rows = [
            {"id": "7920", "extensionId": "7920", "user": {"name": "a", "voicemail": "novm"}},
            {"id": "7921", "extensionId": "7921", "user": {"name": "b", "voicemail": "default"}},
            {"id": "7922", "extensionId": "7922", "user": {"name": "c"}},
        ]
        return {"fetchAllExtensions": {"status": True, "totalCount": 3, "extension": rows}}

    client._graphql = _graphql  # type: ignore[assignment]
    rows = {row["extension"]: row for row in await client.list_extensions()}
    assert "user { name voicemail }" in seen[0]
    assert rows["7920"]["voicemail_enabled"] is False
    assert rows["7921"]["voicemail_enabled"] is True
    assert "voicemail_enabled" not in rows["7922"]
