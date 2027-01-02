# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A change on a FreePBX changes what it names and nothing else (E580, E587).

FreePBX makes a change by deleting the row and adding it again from the request, with its
default for every field that was not sent, and answers "updated". FreeSDN sent only the
changed fields: a new description reset the rest of an inbound route, and a new name an
extension's caller ID, its SIP secret and its emergency caller ID. A new DID or caller ID
that another route has deleted the route.

The stand-in PBX (``_freepbx_fake``) writes as FreePBX's own source does; each test looks at
what is left on it.
"""

from __future__ import annotations

import asyncio
import copy
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from aiohttp import ClientConnectorError

from app.adapters.apply_context import counting_device_writes
from app.adapters.freepbx import rest_client
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.freepbx.exceptions import (
    ARIConnectionError,
    FreePBXApiError,
    FreePBXConnectionError,
)
from app.core import device_slot, transaction_keepalive
from app.core.controller_reach import Operation, operation_var
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.services.adapter_freepbx_base import failed_change
from tests.adapters._freepbx_fake import ROUTE_DEFAULTS, FakeFreePbx, client_of
from tests.adapters._virtual_clock import on_a_virtual_clock

DESK = "from-did-direct,201,1"
SALES = "ext-group,600,1"
#: No field at FreePBX's default.
ROUTE: dict[str, Any] = {
    "description": "Main line",
    "privacyman": True,
    "alertinfo": "ring3",
    "ringing": True,
    "mohclass": "jazz",
    "grppre": "Sales: ",
    "delay_answer": 4,
    "pricid": True,
    "pmmaxretries": "5",
    "pmminlength": "7",
    "reversal": True,
    "rvolume": "8",
    "fanswer": True,
    "destination": DESK,
}
USER: dict[str, Any] = {
    "password": "8642",
    "name": "Desk",
    "ringtimer": 35,
    "noanswer": "x",
    "recording": "out=Always",
    "outboundcid": '"Desk" <5550107921>',
    "sipname": "desk",
    "noanswer_cid": "NA:",
    "busy_cid": "BU:",
    "chanunavail_cid": "CU:",
    "noanswer_dest": SALES,
    "busy_dest": DESK,
    "chanunavail_dest": "app-blackhole,hangup,1",
    "callwaiting": "disabled",
    "recording_in_external": "force",
    "recording_out_external": "yes",
    "recording_in_internal": "never",
    "recording_out_internal": "no",
    "recording_ondemand": "override",
    "recording_priority": 15,
}
#: What only Asterisk's database holds: none at FreePBX's default, "accountcode" missing.
ASTDB = {
    "screen": "memory",
    "pinless": "NOPASSWD",
    "cidnum": "5550107900",
    "rvolume": "9",
    "cwtone": "enabled",
    "answermode": "intercom",
    "intercom": "disabled",
    "dialopts": "",
    "concurrency_limit": "1",
    "cfringtimer": "20",
}

PAIRS = [("5550107911", ""), ("5550107911", "5551234"), ("", ""), ("", "5551234")]


@pytest.fixture
def pbx() -> FakeFreePbx:
    return FakeFreePbx()


def _with_extension(pbx: FakeFreePbx) -> FakeFreePbx:
    pbx.add_user("7921", **USER)
    pbx.astdb.entries.update({f"7921/{key}": value for key, value in ASTDB.items()})
    del pbx.astdb.entries["7921/accountcode"]
    pbx.add_user("7922", name="Other")
    return pbx


def _state(pbx: FakeFreePbx) -> dict[str, Any]:
    """Everything on the PBX that a change could touch."""
    return copy.deepcopy(
        {
            "routes": pbx.routes,
            "users": pbx.users,
            "devices": pbx.devices,
            "mailboxes": pbx.mailboxes,
            "astdb": pbx.astdb.entries,
        }
    )


# ── Inbound routes ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("pair", PAIRS, ids="/".join)
@pytest.mark.parametrize(
    ("change", "changed"),
    [
        ({"description": "Front door"}, {"description": "Front door"}),
        ({"description": ""}, {"description": ""}),
        ({"grppre": "VIP: ", "ringing": False}, {"grppre": "VIP: ", "ringing": False}),
        ({}, {}),
    ],
)
async def test_a_changed_route_keeps_its_other_settings(pbx, pair, change, changed) -> None:
    """E580. E441: also for the routes without a DID."""
    for each in PAIRS:
        pbx.add_route(*each, **ROUTE)
    expected = _state(pbx)
    expected["routes"][pair] |= {**changed, "destination": SALES}

    await client_of(pbx).update_did("/".join(pair), {**change, "destination": SALES})

    assert _state(pbx) == expected
    assert pbx.writes == ["updateInboundRoute"]


@pytest.mark.parametrize("field", sorted(ROUTE.keys() - {"destination"}))
async def test_a_blank_clears_any_field_of_a_route(pbx, field) -> None:
    """E580, review: only the description and the caller ID were cleared. For the others the
    blank was left out, the field stayed, and the change read as applied."""
    pbx.add_route("5550107911", **ROUTE)
    default = {**ROUTE_DEFAULTS, "mohclass": ""}[field]  # FreePBX plays its default for a blank

    await client_of(pbx).update_did("5550107911/", {field: "", "destination": DESK})

    expected = {**ROUTE, field: default}
    assert pbx.routes[("5550107911", "")] == {"extension": "5550107911", "cidnum": "", **expected}


async def test_a_cleared_field_freepbx_kept_is_named(pbx) -> None:
    """E580, review: compared with what was asked."""
    pbx.add_route("5550107911", **ROUTE)
    pbx.keeps = {"grppre"}
    with pytest.raises(FreePBXApiError, match="another value for grppre"):
        await client_of(pbx).update_did("5550107911/", {"grppre": "", "destination": DESK})


async def test_a_route_with_freepbxs_defaults_reads_back_as_sent(pbx) -> None:
    """E580: FreePBX keeps no, 0 and nothing alike, and 3 and 10 for two blank numbers."""
    pbx.add_route("5550107911", destination=DESK, rvolume="0", pmmaxretries="", pmminlength=None)
    await client_of(pbx).update_did("5550107911/", {"description": "x", "destination": DESK})
    route = pbx.routes[("5550107911", "")]
    assert (route["description"], route["pmmaxretries"], route["pmminlength"]) == ("x", "3", "10")


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"description": "x"}, "must name the destination"),
        ({"description": "x", "destination": ""}, "must name the destination"),
        ({"description": "x" * 101, "destination": DESK}, "at most 100 characters of description"),
        ({"cidnum": "555/1", "destination": DESK}, "cidnum cannot hold /"),
        ({"extension": "<5550107912>", "destination": DESK}, "extension cannot hold /"),
    ],
)
async def test_a_route_change_that_would_lose_something_is_refused_unsent(
    pbx, change, match
) -> None:
    """E580."""
    pbx.add_route("5550107911", **ROUTE)
    with pytest.raises(FreePBXApiError, match=f"{match}.*Nothing was sent"):
        await client_of(pbx).update_did("5550107911/", change)
    assert pbx.writes == []


async def test_a_route_that_cannot_be_read_is_not_written(pbx) -> None:
    """E580."""
    pbx.add_route("5550107911", **ROUTE)
    pbx.errors["allInboundRoutes"] = "no scope"
    with pytest.raises(FreePBXApiError, match="no scope"):
        await client_of(pbx).update_did("5550107911/", {"description": "x", "destination": DESK})
    assert pbx.writes == []


async def test_a_route_the_pbx_does_not_have_is_said_so(pbx) -> None:
    pbx.add_route("5550107911", "5551234", **ROUTE)
    with pytest.raises(FreePBXApiError, match="no inbound route 5550107911/") as refused:
        await client_of(pbx).update_did("5550107911/", {"description": "x", "destination": DESK})
    assert refused.value.error_code == "NOT_FOUND" and pbx.writes == []


async def test_what_freepbx_did_not_keep_is_named(pbx) -> None:
    """E580: read back after the write."""
    pbx.add_route("5550107911", **ROUTE)
    pbx.ignores = {"grppre", "alertinfo"}
    with pytest.raises(FreePBXApiError, match="another value for alertinfo, grppre"):
        await client_of(pbx).update_did("5550107911/", {"description": "x", "destination": DESK})


@pytest.mark.parametrize(
    ("old", "change", "new"),
    [
        (("5550107911", ""), {"extension": "5550107912"}, ("5550107912", "")),
        (("5550107911", ""), {"cidnum": "5551234"}, ("5550107911", "5551234")),
        (("5550107911", "5551234"), {"extension": "5550107912"}, ("5550107912", "5551234")),
        (("5550107911", "5551234"), {"cidnum": "5559999"}, ("5550107911", "5559999")),
        # a blank caller ID: the route is for every caller from now on
        (("5550107911", "5551234"), {"cidnum": ""}, ("5550107911", "")),
        (("", "5551234"), {"cidnum": "5559999"}, ("", "5559999")),
        (("", "5551234"), {"extension": "", "cidnum": "5559999"}, ("", "5559999")),
    ],
)
async def test_a_renamed_route_keeps_everything(pbx, old, change, new) -> None:
    """E580: the new route is there before the old one goes. FreePBX's own update cannot
    find a route without a caller ID by its old name. What other modules keep for the route
    stays with the old name, and is said."""
    pbx.add_route(*old, **ROUTE)

    answer = await client_of(pbx).update_did("/".join(old), {**change, "destination": DESK})

    assert answer is not None
    assert f"{'/'.join(old)} is now {'/'.join(new)}" in answer["message"]
    assert "caller ID lookup, fax detection, language, call recording" in answer["message"]

    extension, cidnum = new
    assert pbx.routes == {new: {"extension": extension, "cidnum": cidnum, **ROUTE}}
    assert pbx.writes == ["addInboundRoute", "removeInboundRoute"]


@pytest.mark.parametrize("blank", ["", "  "])
async def test_a_blank_number_does_not_make_a_route_one_for_every_number(pbx, blank) -> None:
    """E580, review: a form that sends the field empty took the calls of every DID."""
    pbx.add_route("5550107911", "5551234", **ROUTE)
    before = _state(pbx)
    with pytest.raises(FreePBXApiError, match="create a route without a number") as refused:
        await client_of(pbx).update_did(
            "5550107911/5551234", {"extension": blank, "destination": DESK}
        )
    assert refused.value.error_code == "INVALID_CONFIG"
    assert "Nothing was sent" in str(refused.value)
    assert _state(pbx) == before and pbx.writes == []


@pytest.mark.parametrize(
    ("old", "change", "taken"),
    [
        (("5550107911", "5551234"), {"extension": "5550107912"}, ("5550107912", "5551234")),
        (("5550107911", "5551234"), {"cidnum": ""}, ("5550107911", "")),
        (("5550107911", ""), {"extension": "5550107912"}, ("5550107912", "")),
    ],
)
async def test_a_route_never_takes_anothers_place(pbx, old, change, taken) -> None:
    """E580 (High): FreePBX deleted the route, added nothing and answered success."""
    pbx.add_route(*old, **ROUTE)
    pbx.add_route(*taken, destination=SALES, description="taken")
    before = _state(pbx)

    with pytest.raises(FreePBXApiError, match=f"{'/'.join(taken)} already") as refused:
        await client_of(pbx).update_did("/".join(old), {**change, "destination": DESK})

    assert refused.value.error_code == "CONFLICT"
    assert _state(pbx) == before and pbx.writes == []


async def test_a_rename_that_leaves_both_routes_says_so(pbx) -> None:
    """E580: the calls still go somewhere, and the operator knows what to remove."""
    pbx.add_route("5550107911", **ROUTE)
    pbx.errors["removeInboundRoute"] = "boom"
    with (
        counting_device_writes() as ledger,
        pytest.raises(FreePBXApiError, match="5550107911/ could not be removed: both exist"),
    ):
        await client_of(pbx).update_did(
            "5550107911/", {"extension": "5550107912", "destination": DESK}
        )
    assert set(pbx.routes) == {("5550107911", ""), ("5550107912", "")}
    assert ledger.took_any()  # recorded as one to look at, not as failed


async def test_a_rename_that_did_not_keep_everything_leaves_the_old_route(pbx) -> None:
    """E580."""
    pbx.add_route("5550107911", **ROUTE)
    pbx.ignores = {"mohclass"}
    with pytest.raises(FreePBXApiError, match="mohclass. The route 5550107911/ was not removed"):
        await client_of(pbx).update_did(
            "5550107911/", {"extension": "5550107912", "destination": DESK}
        )
    assert set(pbx.routes) == {("5550107911", ""), ("5550107912", "")}


@pytest.mark.parametrize(
    ("half_way", "destination", "counted", "match"),
    [
        (True, DESK, (0, 1), "no longer has the inbound route 5550107911/"),
        (False, "nowhere", (1, 0), "valid `destination`"),
    ],
)
async def test_an_error_after_the_route_was_deleted_is_not_a_refusal(
    pbx, half_way, destination, counted, match
) -> None:
    """E580: FreePBX deletes first, so an error can leave no route at all."""
    pbx.add_route("5550107911", **ROUTE)
    pbx.fails_half_way = half_way
    with counting_device_writes() as ledger, pytest.raises(FreePBXApiError, match=match):
        await client_of(pbx).update_did(
            "5550107911/", {"description": "x", "destination": destination}
        )
    assert (ledger.refused, ledger.lost) == counted
    assert bool(pbx.routes) is not half_way


async def test_a_route_with_a_slash_never_deletes_another(pbx) -> None:
    """E441: FreePBX reads "555/1/2" as the DID 555 and the caller ID 1."""
    pbx.add_route("555", "1", **ROUTE)
    pbx.add_route("555", "1/2", **ROUTE)
    with pytest.raises(FreePBXApiError, match="Nothing was sent"):
        await client_of(pbx).delete_did("555/1/2")
    with pytest.raises(FreePBXApiError, match="Nothing was sent"):
        await client_of(pbx).update_did("555/1/2", {"cidnum": "3", "destination": DESK})
    assert pbx.writes == []


@pytest.mark.parametrize("an_object", [False, True])
async def test_the_list_has_the_destination_and_the_prefix(pbx, an_object) -> None:
    """E443: the query did not ask for them. Where FreePBX declares the destination in
    another way, the routes are still listed."""
    pbx.add_route("5550107911", **ROUTE)
    pbx.destination_is_an_object = an_object
    (row,) = await client_of(pbx).list_dids()
    assert {k: row[k] for k in ROUTE if k != "destination"} == {
        k: v for k, v in ROUTE.items() if k != "destination"
    }
    assert row["id"] == "5550107911/"
    assert row.get("destinationConnection") == (None if an_object else f"Extensions:{DESK}")


# ── Extensions ───────────────────────────────────────────────────────────────


async def _change(pbx: FakeFreePbx, **change: Any) -> dict[str, Any] | None:
    return await client_of(pbx).update_extension("7921", change, astdb=pbx.astdb)


@pytest.mark.parametrize(
    ("change", "changed"),
    [
        ({"name": "Lobby"}, {"name": "Lobby"}),
        ({"outboundCid": ""}, {"outboundcid": ""}),
        (
            {"display_name": "Lobby", "caller_id_name": "Lobby", "caller_id_number": "100"},
            {"name": "Lobby", "outboundcid": '"Lobby" <100>'},
        ),
    ],
)
async def test_a_changed_extension_keeps_its_other_settings(pbx, change, changed) -> None:
    """E587 (High): the SIP secret and the caller ID were lost with every change; phones no
    longer registered. An entry that was not there is not there after it: empty dial options
    are not the system's."""
    _with_extension(pbx)
    del pbx.astdb.entries["7921/pinless"]
    expected = _state(pbx)
    expected["users"]["7921"] |= changed

    await _change(pbx, **change)

    assert _state(pbx) == expected
    assert pbx.writes == ["updateCoreUser"]


@pytest.mark.parametrize("has", ["other values", "the PBX's own"])
async def test_a_pbx_with_its_own_advanced_settings_keeps_the_extensions(pbx, has) -> None:
    """E587, review: FreePBX resets the concurrency limit and the call forward ring time to
    its Advanced Settings, not to 3 and 0. Another value there was taken for somebody else's
    edit: it stayed, and every rename answered 502."""
    pbx.astdb.advanced = {"CONCURRENCYLIMITDEFAULT": "7", "CFRINGTIMERDEFAULT": "30"}
    _with_extension(pbx)
    if has == "the PBX's own":
        pbx.astdb.entries |= {"7921/concurrency_limit": "7", "7921/cfringtimer": "30"}
    before = _state(pbx)["astdb"]

    await _change(pbx, name="Lobby")

    assert pbx.users["7921"]["name"] == "Lobby"
    assert pbx.astdb.entries == before


async def test_a_change_to_what_the_pbx_has_already_sends_nothing(pbx) -> None:
    """E587, review: the write would only reset settings."""
    _with_extension(pbx)
    before = _state(pbx)
    await _change(pbx, name="Desk", outboundCid=USER["outboundcid"])
    assert _state(pbx) == before and pbx.writes == [] and pbx.astdb.written == []


@pytest.mark.parametrize("module", [True, False])
@pytest.mark.parametrize("waiting", ["enabled", "disabled"])
async def test_call_waiting_is_sent_in_the_words_freepbx_takes(pbx, waiting, module) -> None:
    """E587: read as yes or no and sent back so, FreePBX refused every change ("String cannot
    represent a non string value: true", lab PBX, 2026-12-22)."""
    pbx.add_user("7920", **{**USER, "callwaiting": waiting})
    pbx.has_call_waiting_module = module

    await client_of(pbx).update_extension("7920", {"name": "Lobby"}, astdb=pbx.astdb)

    assert (pbx.users["7920"]["name"], pbx.users["7920"]["callwaiting"]) == ("Lobby", waiting)


async def test_the_adapter_hands_the_client_its_ami_connection(pbx, monkeypatch) -> None:
    """E587."""
    _with_extension(pbx)
    adapter = _adapter(pbx, monkeypatch)
    expected = _state(pbx)
    expected["users"]["7921"]["name"] = "Lobby"

    changed = await adapter.update_extension("7921", {"name": "Lobby"}, force=True)

    assert changed.success, changed.error
    assert _state(pbx) == expected


def _adapter(pbx: FakeFreePbx, monkeypatch: pytest.MonkeyPatch, **login: str) -> FreePBXAdapter:
    adapter = FreePBXAdapter(
        host="pbx.example.test", username="admin", password="x", read_only=False, **login
    )
    client = client_of(pbx)
    monkeypatch.setattr(type(client), "api_available", True)
    monkeypatch.setattr(adapter, "_rest", client)
    monkeypatch.setattr(adapter, "_ami", pbx.astdb)
    return adapter


@pytest.mark.parametrize("read", [True, False])
async def test_an_extension_with_an_emergency_caller_id_is_not_changed(pbx, read) -> None:
    """E587, project rule: also when FreeSDN cannot read whether it has one."""
    _with_extension(pbx)
    if read:
        pbx.devices["7921"]["emergency_cid"] = "5550100"
    else:
        pbx.hidden = {"coreDevice"}
    before = _state(pbx)
    with pytest.raises(FreePBXApiError, match="does not touch emergency") as refused:
        await _change(pbx, name="Lobby")
    assert "5550100" not in str(refused.value)
    assert refused.value.error_code == "CONFLICT"
    assert _state(pbx) == before and pbx.writes == []


@pytest.mark.parametrize("read", [True, False])
async def test_an_extension_with_an_emergency_caller_id_is_not_deleted(pbx, read) -> None:
    """E587, review, project rule: FreePBX removes the emergency caller ID with it."""
    _with_extension(pbx)
    if read:
        pbx.devices["7921"]["emergency_cid"] = "5550100"
    else:
        pbx.hidden = {"coreDevice"}
    before = _state(pbx)
    with pytest.raises(FreePBXApiError, match="does not touch emergency.*Delete it in") as refused:
        await client_of(pbx).delete_extension("7921")
    assert "5550100" not in str(refused.value)
    assert refused.value.error_code == "CONFLICT"
    assert _state(pbx) == before and pbx.writes == []


async def test_other_extensions_are_deleted_and_a_missing_one_is_said(pbx) -> None:
    """E587, review: an extension that is not there has no emergency caller ID."""
    _with_extension(pbx)
    await client_of(pbx).delete_extension("7922")
    assert set(pbx.users) == {"7921"}
    with pytest.raises(FreePBXApiError, match="does not exists"):
        await client_of(pbx).delete_extension("7922")


async def test_an_extension_with_its_own_music_is_not_changed(pbx) -> None:
    """E587: the one field of the row FreePBX's API cannot write."""
    _with_extension(pbx)
    pbx.users["7921"]["mohclass"] = "jazz"
    with pytest.raises(FreePBXApiError, match="music on hold") as refused:
        await _change(pbx, name="Lobby")
    assert refused.value.error_code == "CONFLICT" and pbx.writes == []


@pytest.mark.parametrize("missing", ["client", "connection", "DBGet", "DBPut"])
async def test_without_ami_an_extension_is_not_written(pbx, missing) -> None:
    """E587: FreePBX resets call screening and more, which only AMI can put back."""
    _with_extension(pbx)
    before = _state(pbx)
    pbx.astdb.connected = missing != "connection"
    pbx.astdb.refuses = {missing}
    with pytest.raises(FreePBXApiError, match="over AMI and could not") as refused:
        await client_of(pbx).update_extension(
            "7921", {"name": "Lobby"}, astdb=None if missing == "client" else pbx.astdb
        )
    assert refused.value.error_code == "CONFLICT"
    text = str(refused.value)
    assert 'write permission "system"' in text and "make the change in FreePBX" in text
    assert _state(pbx) == before and pbx.writes == []


@pytest.mark.parametrize("value", ["a\rAction: Reload", "a\nb"])
async def test_a_setting_with_a_line_break_is_refused_before_anything_is_sent(pbx, value) -> None:
    """E587: AMI is a line protocol."""
    _with_extension(pbx)
    pbx.astdb.entries["7921/accountcode"] = value
    before = _state(pbx)
    with pytest.raises(FreePBXApiError, match="line break"):
        await _change(pbx, name="Lobby")
    assert _state(pbx) == before and pbx.astdb.written == [] and pbx.writes == []


@pytest.mark.parametrize("number", ["79x1", "7921/cidnum", "7921\r\nAction: Reload", "٧٩٢١", ""])
async def test_an_extension_number_is_digits(pbx, number) -> None:
    """E587: it is part of the name of an entry in Asterisk's database."""
    _with_extension(pbx)
    with pytest.raises(FreePBXApiError, match="digits only"):
        await client_of(pbx).update_extension(number, {"name": "Lobby"}, astdb=pbx.astdb)
    assert pbx.calls == [] and pbx.astdb.written == []


async def test_a_setting_somebody_changed_in_between_is_not_overwritten(pbx) -> None:
    """E587: FreePBX would have set it to "disabled"."""
    _with_extension(pbx)
    pbx.changed_in_between = {"7921/answermode": "handsfree"}
    with pytest.raises(FreePBXApiError, match='was "intercom", is now "handsfree"'):
        await _change(pbx, name="Lobby")
    assert pbx.astdb.entries["7921/answermode"] == "handsfree"
    assert pbx.astdb.entries["7921/screen"] == "memory"


@pytest.mark.parametrize("key", ["cfringtimer", "concurrency_limit"])
async def test_an_advanced_setting_somebody_changed_in_between_stays(pbx, key) -> None:
    """E587, third review: any value there was taken for the PBX's own default, and one an
    administrator set in that minute was written over."""
    _with_extension(pbx)
    before = dict(pbx.astdb.entries)
    pbx.changed_in_between = {f"7921/{key}": "45"}
    with pytest.raises(FreePBXApiError, match=f'was "{ASTDB[key]}", is now "45"'):
        await _change(pbx, name="Lobby")
    assert pbx.astdb.entries == {**before, f"7921/{key}": "45"}


@pytest.mark.parametrize("trouble", ["a slow PBX", "no permission", "a slower answer"])
@on_a_virtual_clock
async def test_an_extensions_own_values_come_back_whatever_the_pbx_says_of_its_defaults(
    pbx, trouble
) -> None:
    """E587, fourth review: the PBX's defaults were read while the settings were put back,
    within two seconds. A slower PBX, or an API application that may not read them, made
    FreePBX's reset look like somebody's change, and it stayed."""
    _with_extension(pbx)
    before = _state(pbx)
    pbx.astdb.advanced = {"CONCURRENCYLIMITDEFAULT": "5", "CFRINGTIMERDEFAULT": "40"}
    if trouble == "a slow PBX":
        pbx.takes = 4.7
    elif trouble == "no permission":
        pbx.errors["fetchAdvanceSetting"] = "Unauthorized"
    elif trouble == "a slower answer":
        pbx.takes_for["fetchAdvanceSetting"] = 60
    clock = asyncio.get_running_loop().time
    began = clock()
    await _change(pbx, name="Lobby")
    before["users"]["7921"]["name"] = "Lobby"
    assert _state(pbx) == before
    assert clock() - began <= 20


async def test_settings_that_were_not_put_back_are_named_with_their_values(
    pbx, monkeypatch
) -> None:
    """E587: somebody can set them by hand. The text is not cut or hidden on its way."""
    _with_extension(pbx)
    pbx.astdb.refuses_after_the_first = "DBPut"
    with counting_device_writes() as ledger:
        failed = await _adapter(pbx, monkeypatch).update_extension(
            "7921", {"name": "Lobby"}, force=True
        )
    assert reply_text(failed.error) == failed.error
    said = failed.data["by_hand"]
    for each in (
        'call screening (was "memory")',
        'pinless dialing (was "NOPASSWD")',
        'ringer volume override (was "9")',
        'call waiting tone (was "enabled")',
        'internal auto answer (was "intercom")',
        'intercom mode (was "disabled")',
        'Asterisk dial options (was "")',
        'outbound concurrency limit (was "1")',
        'call forward ring time (was "20")',
        'CID Num Alias (was "5550107900")',
    ):
        assert each in said, said
    assert "account code" not in said  # removed again: only writing one was refused
    assert len(said) <= 800  # what the change's record keeps
    assert ledger.took_any()  # recorded as one to look at, not as failed


async def test_only_the_pbxs_own_words_are_hidden(pbx, monkeypatch) -> None:
    """E587, review: the list was hidden with an error text that may hold a credential, and
    by "NOPASSWD" with a ":" further on. Each value is judged alone, and its name stays."""
    _with_extension(pbx)
    pbx.astdb.entries["7921/dialopts"] = "Ttr:5"
    pbx.complains["updateCoreUser"] = "SQLSTATE[HY000] login failed, password=hunter2"
    pbx.astdb.refuses_after_the_first = "DBPut"
    pbx.astdb.entries["7921/rvolume"] = "secret=9"

    failed = await _adapter(pbx, monkeypatch).update_extension("7921", {"name": "x"}, force=True)

    answer = failed_change(failed)
    assert 'pinless dialing (was "NOPASSWD")' in answer.detail
    assert 'Asterisk dial options (was "Ttr:5")' in answer.detail
    assert "ringer volume override (was a value that is not shown)" in answer.detail
    assert answer.detail.endswith(REPLY_TEXT_HIDDEN)
    assert "hunter2" not in answer.detail and "secret=9" not in answer.detail


async def test_asterisk_that_stops_answering_is_not_asked_on(pbx, monkeypatch) -> None:
    """E587, review: every question waited ten seconds, the PBX's turn and the request with
    it. What was not reached is named."""
    _with_extension(pbx)
    with pytest.raises(FreePBXApiError) as failed:
        # twelve reads and the write that shows FreeSDN may write come before the change
        pbx.astdb.answers_left = 13 + 3
        await _change(pbx, name="Lobby")
    assert pbx.astdb.unanswered == 1
    assert pbx.astdb.entries["7921/screen"] == "memory"
    said = str(failed.value)
    assert "call screening" not in said
    assert 'pinless dialing (was "NOPASSWD")' in said and 'CID Num Alias (was "5550107900")' in said


async def test_putting_the_settings_back_has_one_time_limit(pbx, monkeypatch) -> None:
    """E587, review: an Asterisk that answers slowly held the request for minutes."""
    monkeypatch.setattr(rest_client, "PUT_BACK_SECONDS", 0.05, raising=False)
    _with_extension(pbx)
    pbx.complains["updateCoreUser"] = "slow from here"

    def _slow() -> None:
        pbx.astdb.takes = 0.02 if pbx.writes else 0.0

    pbx.astdb.asked = _slow
    with pytest.raises(FreePBXApiError, match='by hand.*CID Num Alias .was "5550107900"'):
        await _change(pbx, name="Lobby")


async def test_a_setting_that_was_not_removed_again_is_named(pbx) -> None:
    """E587."""
    _with_extension(pbx)
    pbx.astdb.refuses = {"DBDel"}
    with pytest.raises(FreePBXApiError, match=r"by hand.*account code \(was not set\)\."):
        await _change(pbx, name="Lobby")


async def test_a_change_that_is_cancelled_puts_the_settings_back(pbx, monkeypatch, caplog) -> None:
    """E587: FreePBX had reset them by then. Review: the log said nothing; it has the names,
    not the values."""
    _with_extension(pbx)
    settings = dict(pbx.astdb.entries)
    write = pbx.graphql

    async def _cut_off(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
        answer = await write(query, variables, **kwargs)
        if query.startswith("mutation"):
            raise asyncio.CancelledError
        return answer

    client = client_of(pbx)
    monkeypatch.setattr(client, "_graphql_uncounted", _cut_off)
    with pytest.raises(asyncio.CancelledError):
        await client.update_extension("7921", {"name": "Lobby"}, astdb=pbx.astdb)
    assert pbx.astdb.entries == settings
    assert "extension 7921: its user was not checked" in caplog.text
    assert "call screening, pinless dialing" in caplog.text
    assert "NOPASSWD" not in caplog.text and "memory" not in caplog.text


async def test_a_change_that_is_stopped_while_the_settings_go_back_names_them(pbx, caplog) -> None:
    """E587, review: neither the record nor the log said that some may be reset."""
    _with_extension(pbx)
    settings = dict(pbx.astdb.entries)

    def _stop() -> None:
        if pbx.writes:
            pbx.astdb.asked = None
            raise asyncio.CancelledError

    pbx.astdb.asked = _stop
    with pytest.raises(asyncio.CancelledError) as stopped:
        await _change(pbx, name="Lobby")
    (note,) = stopped.value.__notes__
    assert "stopped while it put back settings" in note
    assert 'call screening (was "memory")' in note and "account code (was not set)" in note
    assert "call screening, pinless dialing" in caplog.text and "NOPASSWD" not in caplog.text
    assert pbx.astdb.entries == settings  # all the same, once more


@on_a_virtual_clock
async def test_a_change_that_is_stopped_while_the_user_is_gone_says_so(pbx, monkeypatch) -> None:
    """E587, review: the record asked to look at the extension, and did not say that its
    user was missing."""
    _with_extension(pbx)
    pbx.unanswered = [["gone"]]
    change = asyncio.create_task(_change(pbx, name="Lobby"))
    await asyncio.sleep(6)
    change.cancel()
    with pytest.raises(asyncio.CancelledError) as stopped:
        await change
    said = " ".join(getattr(stopped.value, "__notes__", ()))
    assert "removed the user of extension 7921 and did not write it again" in said
    assert 'call screening (was "memory")' in said


@pytest.mark.parametrize(
    "steps", [["", "made"], ["gone", "", "made"], ["unread", "", "gone", "made"]], ids="-".join
)
@on_a_virtual_clock
async def test_a_change_freepbx_makes_after_its_answer_was_lost(pbx, monkeypatch, steps) -> None:
    """E587, review: FreeSDN put the settings back before FreePBX reset them. It waits, sends
    nothing a second time, and keeps the PBX's turn meanwhile."""
    _with_extension(pbx)
    expected = _state(pbx)
    expected["users"]["7921"]["name"] = "Lobby"
    pbx.unanswered = [list(steps)]
    lease, kept = object(), []
    monkeypatch.setattr(device_slot, "prolong", lambda held, seconds: kept.append((held, seconds)))
    transaction_keepalive.track_turn(lease)

    with counting_device_writes() as ledger:
        await _change(pbx, name="Lobby")

    assert _state(pbx) == expected
    assert pbx.writes == ["updateCoreUser"]
    assert (ledger.accepted, ledger.lost) == (1, 0)
    assert kept and all(held is lease and seconds >= 60 for held, seconds in kept)


@on_a_virtual_clock
async def test_settings_freepbx_resets_after_the_users_row_are_put_back(pbx) -> None:
    """E587, review: FreePBX writes the user's row first and Asterisk's database after it.
    FreeSDN saw the row, found every setting as it was, and FreePBX reset them then."""
    _with_extension(pbx)
    expected = _state(pbx)
    expected["users"]["7921"]["name"] = "Lobby"
    pbx.unanswered = [["row", "", "made"]]

    await _change(pbx, name="Lobby")
    pbx.finish()

    assert _state(pbx) == expected
    assert pbx.writes == ["updateCoreUser"]


@pytest.mark.parametrize("change", [{"name": "Lobby"}, {"outboundCid": "5550200"}])
@on_a_virtual_clock
async def test_settings_that_were_not_reset_yet_are_named(pbx, change) -> None:
    """E587, review: the row was there and Asterisk's database was not written, and the
    answer was "updated"."""
    _with_extension(pbx)
    pbx.unanswered = [["row"]]
    with counting_device_writes() as ledger, pytest.raises(FreePBXApiError) as failed:
        await _change(pbx, **change)
    said = failed.value.by_hand
    assert "made the change of extension 7921, but had not finished it" in said
    assert 'call screening (was "memory")' in said and "Pending changes" in said
    assert ledger.took_any() or ledger.lost


@on_a_virtual_clock
async def test_a_change_that_may_still_come_names_the_settings(pbx) -> None:
    """E587, review: nobody could tell what FreePBX would reset later."""
    _with_extension(pbx)
    before = _state(pbx)
    pbx.unanswered = [[]]
    with (
        counting_device_writes() as ledger,
        pytest.raises(FreePBXApiError, match="may still make this change") as failed,
    ):
        await _change(pbx, name="Lobby")
    assert 'call screening (was "memory")' in failed.value.by_hand
    assert "account code (was not set)" in failed.value.by_hand
    assert pbx.writes == ["updateCoreUser"] and _state(pbx) == before
    assert ledger.lost == 1


@pytest.mark.parametrize("again", [[], [["", "made"]]], ids=["answered", "lost as well"])
@pytest.mark.parametrize(
    "steps", [["gone"], ["gone", "unread", "", "unread"]], ids=["gone", "some reads fail"]
)
@on_a_virtual_clock
async def test_a_user_that_stays_gone_is_written_again_once(pbx, steps, again) -> None:
    """E587, review: only once the first write must be over. Second review (High): a read
    that failed began the count again, and the user stayed gone with "it was not made"."""
    _with_extension(pbx)
    before = _state(pbx)
    pbx.unanswered = [list(steps), *map(list, again)]
    pbx.given_up_after = 15
    began = asyncio.get_running_loop().time()
    written: list[float] = []
    take = pbx.graphql

    async def _noted(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
        if query.startswith("mutation"):
            written.append(asyncio.get_running_loop().time() - began)
        return await take(query, variables, **kwargs)

    client = client_of(pbx)
    client._graphql_uncounted = _noted  # type: ignore[method-assign]
    with pytest.raises(
        FreePBXApiError, match="wrote the user again as it was.*is not changed"
    ) as failed:
        await client.update_extension("7921", {"name": "Lobby"}, astdb=pbx.astdb)
    assert written[1] >= 20
    assert _state(pbx) == before
    assert pbx.writes == ["updateCoreUser", "updateCoreUser"]
    if again:  # FreePBX may be at the settings still: nothing shows when it is done
        assert 'call screening (was "memory")' in failed.value.by_hand


@pytest.mark.parametrize(
    "steps",
    [["gone", *["unread"] * 30], ["", "gone", *["unread"] * 30]],
    ids=["the first read", "the second read"],
)
@on_a_virtual_clock
async def test_a_user_that_was_gone_when_the_reads_began_to_fail_is_lost(
    pbx, monkeypatch, steps
) -> None:
    """E587, second review (High): "it was not made", nobody was told, and the extension had
    no user. One read is not enough to write the user again: FreePBX may be about to."""
    _with_extension(pbx)
    pbx.unanswered, pbx.given_up_after = [list(steps)], 15
    failed = await _adapter(pbx, monkeypatch).update_extension(
        "7921", {"name": "Lobby"}, force=True
    )
    assert failed.error_code == "extension_user_lost"
    said = failed_change(failed).detail
    assert "removed the user of extension 7921 and did not write it again" in said
    assert 'call screening (was "memory")' in said and "Pending changes" in said
    assert pbx.writes == ["updateCoreUser"]


@pytest.mark.parametrize(
    ("steps", "writes"),
    [(["gone", "", *["unread"] * 30], 1), (["gone", "", "unread", ""], 2)],
    ids=["the reads go on failing", "one more is answered"],
)
@on_a_virtual_clock
async def test_the_user_is_written_again_only_after_a_read_that_found_none(
    pbx, steps, writes
) -> None:
    """E587, third review: two reads had found no user, the last one was not answered, and
    FreeSDN wrote the user again: FreePBX may have written it by then."""
    _with_extension(pbx)
    pbx.unanswered, pbx.given_up_after = [list(steps)], 15
    asked: list[str] = []
    take = pbx.graphql

    async def _noted(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
        asked.append("write" if query.startswith("mutation") else "not answered")
        answer = await take(query, variables, **kwargs)
        if asked[-1] != "write":
            asked[-1] = "answered"
        return answer

    client = client_of(pbx)
    client._graphql_uncounted = _noted  # type: ignore[method-assign]
    with pytest.raises(FreePBXApiError):
        await client.update_extension("7921", {"name": "Lobby"}, astdb=pbx.astdb)
    assert asked.count("write") == writes
    sent = [at for at, what in enumerate(asked) if what == "write"]
    assert all(asked[at - 1] == "answered" for at in sent), asked


@pytest.mark.parametrize("answer", ["none", "an error", "updated"])
@on_a_virtual_clock
async def test_a_user_that_could_not_be_read_after_the_change_may_be_lost(
    pbx, monkeypatch, answer
) -> None:
    """E587, third review: only whoever made the change read that the extension should be
    looked at, after one read of five seconds. The code is what the administrators are told
    by."""
    _with_extension(pbx)
    pbx.given_up_after = 15
    if answer == "none":
        pbx.unanswered = [["unread"] * 30]
    else:
        pbx.reads_lost = 30
        pbx.fails_half_way = 1
        pbx.says_it_worked = answer == "updated"
    with counting_device_writes() as ledger:
        failed = await _adapter(pbx, monkeypatch).update_extension(
            "7921", {"name": "Lobby"}, force=True
        )
    assert failed.error_code == "extension_user_not_read"
    said = failed_change(failed).detail
    assert "could not read the extension after it: its user may be missing" in said
    # Only a write whose answer was lost can reset them later.
    assert ("FreePBX may reset settings" in said) is (answer == "none")
    assert pbx.writes == ["updateCoreUser"] and ledger.lost == 1


@pytest.mark.parametrize("gone", [True, False])
@on_a_virtual_clock
async def test_a_read_that_fails_after_freepbxs_error_is_not_the_last(pbx, gone) -> None:
    """E587, third review: the user was gone, and FreeSDN looked once."""
    _with_extension(pbx)
    before = _state(pbx)
    pbx.reads_lost, pbx.given_up_after = 2, 15
    if gone:
        pbx.fails_half_way = 1
    else:
        pbx.errors["updateCoreUser"] = "Not today"
    said = "wrote the user again as it was.*is not changed" if gone else "Not today"
    with pytest.raises(FreePBXApiError, match=said):
        await _change(pbx, name="Lobby")
    assert _state(pbx) == before


@pytest.mark.parametrize(
    ("takes", "ari"), [(4.7, "answers"), (3, "behind a firewall"), (2, "one by one")]
)
@pytest.mark.parametrize(
    "change",
    [
        {"name": "Lobby"},
        {"name": "Lobby", "voicemail_enabled": False},
        {"voicemail_enabled": True, "voicemail_pin": "4821"},
    ],
    ids=["name", "name and voicemail", "PIN"],
)
@on_a_virtual_clock
async def test_a_slow_pbx_still_takes_a_change(pbx, monkeypatch, takes, ari, change) -> None:
    """E587, third review: one question after the other, and eight seconds for an ARI port no
    change needs, took the time a change may begin in: every rename was refused for good.
    Fourth review: asked together, a PBX that works them off one by one had one read's time
    for all of them."""
    pbx.one_at_a_time = ari == "one by one"
    _with_a_mailbox(pbx)
    adapter = _adapter(pbx, monkeypatch)
    adapter.needs_ari = False  # as for every configuration write

    async def _login() -> None:
        await asyncio.sleep(takes)

    async def _ari_login() -> None:
        await asyncio.sleep(8 if ari == "behind a firewall" else takes)
        if ari == "behind a firewall":
            raise ARIConnectionError("ARI connection to pbx.example.test:8088 failed")

    async def _ami_login() -> None:
        return None

    monkeypatch.setattr(adapter._rest, "connect", _login)
    monkeypatch.setattr(adapter._ari, "connect", _ari_login)
    monkeypatch.setattr(pbx.astdb, "connect", _ami_login, raising=False)
    pbx.takes = takes
    clock = asyncio.get_running_loop().time
    arrived = clock()
    held = operation_var.set(Operation(arrived=arrived))
    try:
        await adapter.connect()
        changed = await adapter.update_extension("7921", change, force=True)
    finally:
        operation_var.reset(held)
    assert changed.success, changed.error
    assert pbx.users["7921"]["name"] == change.get("name", "Desk")
    box = pbx.mailboxes.get("7921", {}).get("password")
    assert box == ("4821" if "voicemail_pin" in change else None if len(change) > 1 else "1111")
    assert clock() - arrived <= 52


@pytest.mark.parametrize("asterisk", ["answers", "is gone too"])
@on_a_virtual_clock
async def test_a_change_that_never_left_alarms_nobody(pbx, monkeypatch, asterisk) -> None:
    """E587, fourth review: the PBX went away just before the change was sent. Every
    administrator read that it may have lost an extension."""
    _with_extension(pbx)
    before = _state(pbx)
    take, away = pbx.graphql, False

    async def _gone(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
        nonlocal away
        away = away or query.startswith("mutation")
        if not away:
            return await take(query, variables, **kwargs)
        if asterisk != "answers":
            pbx.astdb.answers_left = 0
        key: Any = SimpleNamespace(host="pbx.example.test", port=443, ssl=None)
        refused = ClientConnectorError(key, OSError(111, "refused"))
        raise FreePBXConnectionError("FreePBX GraphQL request failed: refused") from refused

    monkeypatch.setattr(pbx, "graphql", _gone)
    with counting_device_writes() as ledger:
        failed = await _adapter(pbx, monkeypatch).update_extension(
            "7921", {"name": "Lobby"}, force=True
        )
        said = failed_change(failed)
    assert not failed.success and failed.error_code is None
    assert "by hand" not in said.detail and "missing" not in said.detail
    assert _state(pbx) == before and not ledger.took_any()


def _slow_reads(pbx: FakeFreePbx) -> None:
    pbx.takes = 4.5


def _slow_reads_and_asterisk(pbx: FakeFreePbx) -> None:
    pbx.takes, pbx.astdb.takes = 3, 0.4


@pytest.mark.parametrize("slow", [None, _slow_reads, _slow_reads_and_asterisk])
@pytest.mark.parametrize(
    "steps",
    [[], ["unread"] * 30, ["gone", *["unread"] * 30], ["gone"], ["row"], ["", "", "made"]],
    ids=["not made", "unread", "gone, unread", "gone", "row", "made"],
)
@pytest.mark.parametrize("already", [0, 5])
@on_a_virtual_clock
async def test_a_change_ends_within_its_request(pbx, slow, steps, already) -> None:
    """E587, review: up to 115 seconds, and nginx answers 504 after 60: whoever made the
    change never read what became of it. ``already`` is what the request took before."""
    _with_extension(pbx)
    pbx.unanswered, pbx.given_up_after = [list(steps)], 15
    if slow is not None:
        slow(pbx)
    clock = asyncio.get_running_loop().time
    operation = Operation()
    operation.arrived = clock() - already
    arrived = clock() - already
    held = operation_var.set(operation)
    try:
        await _change(pbx, name="Lobby")
    except FreePBXApiError as exc:
        # Either nothing was sent, or what to look at is said.
        assert getattr(exc, "by_hand", "") or not pbx.writes or "wrote the user again" in str(exc)
    finally:
        operation_var.reset(held)
    assert clock() - arrived <= 52


@on_a_virtual_clock
async def test_a_pbx_too_slow_to_check_a_change_is_sent_none(pbx) -> None:
    """E587, review: the time left would not do to see what FreePBX did with it."""
    _with_extension(pbx)
    before = _state(pbx)
    pbx.takes = 9
    with counting_device_writes() as ledger, pytest.raises(FreePBXApiError) as failed:
        await _change(pbx, name="Lobby")
    assert "answers too slowly" in str(failed.value)
    assert "Nothing was sent to the PBX. Make the change in FreePBX" in str(failed.value)
    assert pbx.writes == [] and _state(pbx) == before
    assert not ledger.lost and not ledger.took_any()


@on_a_virtual_clock
async def test_a_new_pin_whose_answer_was_lost_waits_for_freepbx(pbx) -> None:
    """E587, review: the mailbox's settings were put back before FreePBX reset them. Second
    review: the answer did not say that the PIN was probably set, or how to check it."""
    _with_a_mailbox(pbx)
    settings = dict(pbx.astdb.entries)
    pbx.unanswered = [["", "", "made"]]

    def _go_on() -> None:
        if pbx.writes:
            pbx.go_on()

    pbx.astdb.asked = _go_on
    with pytest.raises(FreePBXApiError, match="the PIN was probably set") as failed:
        await _change(pbx, voicemail_enabled=True, voicemail_pin="4821")
    assert r"call *98" in str(failed.value) and "4821" not in str(failed.value)
    assert pbx.mailboxes["7921"]["password"] == "4821"
    assert pbx.astdb.entries == settings


@on_a_virtual_clock
async def test_a_new_pin_that_may_still_come_names_the_settings(pbx) -> None:
    """E587, review."""
    _with_a_mailbox(pbx)
    pbx.unanswered = [[]]
    with pytest.raises(FreePBXApiError, match="may still make this change") as failed:
        await _change(pbx, voicemail_enabled=True, voicemail_pin="4821")
    assert 'Require From Same Extension off (was "yes")' in failed.value.by_hand
    assert "4821" not in str(failed.value)


@pytest.mark.parametrize("change", [{"name": "Lobby"}, {}])
async def test_voicemail_off_that_is_off_does_not_stop_a_change(pbx, change) -> None:
    """E587, review: FreePBX refuses to turn off what is off, after the name was changed."""
    _with_extension(pbx)
    await _change(pbx, **change, voicemail_enabled=False)
    assert pbx.users["7921"]["name"] == change.get("name", "Desk")
    assert pbx.writes == ["updateCoreUser"] * len(change)


async def test_what_freepbx_did_not_keep_of_an_extension_is_named(pbx) -> None:
    """E587: never "updated". The user's login PIN is not named."""
    _with_extension(pbx)
    pbx.ignores = {"callwaiting", "password"}
    with pytest.raises(FreePBXApiError, match="another value for a field.*, callwaiting") as caught:
        await _change(pbx, name="Lobby")
    assert "8642" not in str(caught.value) and "password" not in str(caught.value)


async def test_the_users_pin_is_in_no_error_or_log_line(pbx, caplog) -> None:
    """E587: every change sends it back, and FreePBX's own error can quote what was sent."""

    class _Web:
        """The HTTP session, with the PBX behind it."""

        def __init__(self, answer: dict[str, Any]) -> None:
            self.status = 400 if "errors" in answer else 200
            self.text = AsyncMock(return_value=json.dumps(answer))

        async def __aenter__(self) -> _Web:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

    caplog.set_level("DEBUG")
    _with_extension(pbx)
    pbx.errors["updateCoreUser"] = 'Expected type Int, found "8642" in $input'
    client = client_of(pbx)
    del client._graphql_uncounted  # the real one
    client._ensure_oauth2_token = AsyncMock(return_value="t")  # type: ignore[method-assign]
    client._session = SimpleNamespace(  # type: ignore[assignment]
        post=lambda _url, **sent: _Web(pbx.answer(sent["json"]["query"], sent["json"]["variables"]))
    )
    with pytest.raises(FreePBXApiError) as caught:
        await client.update_extension("7921", {"name": "Lobby"}, astdb=pbx.astdb)
    assert pbx.sent[0][1]["password"] == "8642"
    assert "8642" not in str(caught.value) and "8642" not in caplog.text


@pytest.mark.parametrize("says_it_worked", [False, True])
async def test_a_user_the_pbx_lost_is_written_again_as_it_was(pbx, says_it_worked) -> None:
    """E587: FreePBX deletes the row first. The change is not made, and is not said to be."""
    _with_extension(pbx)
    before = _state(pbx)
    pbx.fails_half_way, pbx.says_it_worked = 1, says_it_worked
    with pytest.raises(FreePBXApiError, match="wrote the user again as it was.*is not changed"):
        await _change(pbx, name="Lobby")
    assert _state(pbx) == before
    assert pbx.writes == ["updateCoreUser", "updateCoreUser"]


@pytest.mark.parametrize("says_it_worked", [False, True])
async def test_a_user_the_pbx_lost_for_good_is_said_so(pbx, monkeypatch, says_it_worked) -> None:
    """E587: written once more, then told, with a code of its own for the alert."""
    _with_extension(pbx)
    pbx.fails_half_way, pbx.says_it_worked = 9, says_it_worked
    with counting_device_writes() as ledger:
        failed = await _adapter(pbx, monkeypatch).update_extension(
            "7921", {"name": "Lobby"}, force=True
        )
    assert failed.error_code == "extension_user_lost"
    assert "removed the user of extension 7921 and did not write it again" in failed.error
    assert pbx.writes == ["updateCoreUser", "updateCoreUser"]
    assert ledger.took_any()


@pytest.mark.parametrize(
    ("field", "value"),
    [("tech", "sip"), ("email", "a@example.test"), ("maxcontacts", 3), ("umEnable", False)],
)
async def test_a_field_that_would_reset_the_extension_is_refused_unsent(pbx, field, value) -> None:
    """E587: only FreePBX's ``updateExtension`` sets these."""
    _with_extension(pbx)
    with pytest.raises(FreePBXApiError, match="(tech|email|maxContacts|umEnable): "):
        await _change(pbx, **{"name": "Lobby", field: value})
    assert pbx.writes == []


async def test_a_change_that_names_nothing_is_refused(pbx) -> None:
    """E587: an empty ``updateExtension`` was sent, which reset the extension too."""
    _with_extension(pbx)
    with pytest.raises(FreePBXApiError, match="names nothing FreeSDN can change"):
        await _change(pbx, is_active=True)
    assert pbx.writes == []


async def test_a_name_freepbx_cannot_hold_is_refused_unsent(pbx) -> None:
    """E587: the user's row is deleted before the longer name is refused."""
    _with_extension(pbx)
    with pytest.raises(FreePBXApiError, match="at most 50 characters of name"):
        await _change(pbx, name="x" * 51)
    assert pbx.writes == []


async def test_an_extension_without_a_user_is_not_made_one(pbx) -> None:
    """E587: FreePBX's write adds a user where there was none."""
    with pytest.raises(FreePBXApiError, match="lists no user for") as refused:
        await _change(pbx, name="Lobby")
    assert refused.value.error_code == "NOT_FOUND"
    assert pbx.writes == [] and pbx.users == {}


async def test_an_extension_that_cannot_be_read_is_not_written(pbx) -> None:
    """E587."""
    _with_extension(pbx)
    pbx.errors["fetchExtension"] = "no scope"
    with pytest.raises(FreePBXApiError, match="no scope"):
        await _change(pbx, name="Lobby")
    assert pbx.writes == [] and pbx.astdb.written == []


BOX = {
    "context": "default",
    "password": "1111",
    "name": "Desk",
    "email": "desk@example.test",
    "pager": "p@example.test",
    "attach": "yes",
    "saycid": "yes",
    "envelope": "no",
    "delete": "yes",
}
#: Settings of a mailbox that Asterisk's database holds. "busy" has no state of its own.
MAILBOX_ASTDB = {
    "7921/novmpw": "yes",
    "7921/novmstar": "yes",
    "7921/vmx/unavail/state": "enabled",
    "7921/vmx/temp/state": "disabled",
    "7921/vmx/unavail/0/ext": "600",
    "7921/vmx/unavail/0/context": "from-internal",
    "7921/vmx/unavail/0/pri": "1",
    "7921/vmx/unavail/1/ext": "601",
}
UPDATED = "Extension 7921 updated"


@pytest.mark.parametrize("trouble", ["an error", "no answer"])
async def test_an_extension_whose_emergency_caller_id_is_unread_is_not_deleted(
    pbx, trouble
) -> None:
    """E587, review: a general error, and nobody knew whether something was sent."""
    _with_extension(pbx)
    take = pbx.graphql

    async def _fails(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
        if "coreDevice" in query and trouble == "no answer":
            raise FreePBXConnectionError("FreePBX GraphQL request failed: ") from TimeoutError()
        if "coreDevice" in query:
            raise FreePBXApiError("FreePBX GraphQL error: Internal server error")
        return await take(query, variables, **kwargs)

    client = client_of(pbx)
    client._graphql_uncounted = _fails  # type: ignore[method-assign]
    with counting_device_writes() as ledger, pytest.raises(FreePBXApiError) as refused:
        await client.delete_extension("7921")
    assert refused.value.error_code == "CONFLICT"
    assert "Delete it in FreePBX" in str(refused.value)
    assert pbx.writes == [] and not ledger.lost


def _with_a_mailbox(pbx: FakeFreePbx, **box: Any) -> None:
    _with_extension(pbx)
    pbx.mailboxes["7921"] = {**BOX, **box}
    pbx.users["7921"]["voicemail"] = pbx.mailboxes["7921"]["context"]
    pbx.astdb.entries.update(MAILBOX_ASTDB)


async def test_a_new_pin_keeps_the_mailbox(pbx) -> None:
    """E587: the mailbox's name, e-mail address, pager and options were blank after it, and
    its own phone was asked for the PIN again."""
    _with_a_mailbox(pbx)
    expected = _state(pbx)
    expected["mailboxes"]["7921"]["password"] = "4821"

    answer = await _change(pbx, voicemail_enabled=True, voicemail_pin="4821")

    assert _state(pbx) == expected
    assert pbx.writes == ["enableVoiceMail"]
    # the PIN that is there is not read
    assert all("password" not in query for query, _ in pbx.calls)
    # what FreePBX does not show cannot be kept: said, as nobody can see it is gone
    assert answer is not None and answer["message"] == (
        f"{UPDATED}. FreePBX resets other mailbox options such as the message limit."
    )


@pytest.mark.parametrize("named", [{}, {"name": "Lobby"}], ids=["the PIN", "with a name"])
@pytest.mark.parametrize("trouble", ["not connected", "DBGet"])
async def test_no_new_pin_while_ami_does_not_answer(pbx, trouble, named) -> None:
    """E1573: AMI is set up and did not answer just then. The PIN was sent all the same,
    and what it reset was named after it was gone."""
    _with_a_mailbox(pbx)
    before = _state(pbx)
    if trouble == "DBGet":
        pbx.astdb.refuses = {"DBGet"}
    else:
        pbx.astdb.connected = False

    with pytest.raises(FreePBXApiError, match="Try again") as refused:
        await _change(pbx, voicemail_enabled=True, voicemail_pin="4821", **named)

    assert refused.value.error_code == "CONFLICT"
    assert "4821" not in str(refused.value)
    assert _state(pbx) == before and pbx.writes == [] and pbx.astdb.written == []


@pytest.mark.parametrize("login", ["ami_secret", "ami_username"])
async def test_the_adapter_tells_ami_that_is_down_from_none(pbx, monkeypatch, login) -> None:
    """E1573: an AMI login of its own was entered, so AMI is there to be tried again."""
    _with_a_mailbox(pbx)
    pbx.astdb.connected = False
    adapter = _adapter(pbx, monkeypatch, **{login: "x"})
    pin = {"voicemail_enabled": True, "voicemail_pin": "4821"}

    changed = await adapter.update_extension("7921", pin, force=True)

    assert (changed.success, changed.error_code) == (False, "CONFLICT")
    assert "AMI is not connected. Try again" in changed.error
    assert pbx.writes == []


async def test_the_adapter_sends_a_pin_where_no_ami_is_set_up(pbx, monkeypatch) -> None:
    """E1573: with the web login only, as before. AMI does not take that one here."""
    _with_a_mailbox(pbx)
    pbx.astdb.connected = False
    adapter = _adapter(pbx, monkeypatch)
    pin = {"voicemail_enabled": True, "voicemail_pin": "4821"}

    changed = await adapter.update_extension("7921", pin, force=True)

    assert changed.success, changed.error
    assert "message limit. Without AMI" in changed.message
    assert pbx.writes == ["enableVoiceMail"]


async def test_a_new_pin_without_ami_says_what_to_check(pbx) -> None:
    """E587: a PIN needs no AMI, and what only AMI can put back is said."""
    _with_a_mailbox(pbx)
    pin = {"voicemail_enabled": True, "voicemail_pin": "4821"}

    answer = await client_of(pbx).update_extension("7921", pin, astdb=None)

    assert pbx.mailboxes["7921"] == {**BOX, "password": "4821"}
    assert pbx.astdb.written == []
    assert answer is not None and "message limit. Without AMI" in answer["message"]
    assert "Require From Same Extension" in answer["message"]


async def test_a_mailbox_setting_that_was_not_put_back_is_named(pbx) -> None:
    """E587."""
    _with_a_mailbox(pbx)
    pbx.astdb.refuses = {"DBPut"}
    with pytest.raises(FreePBXApiError) as failed:
        await _change(pbx, voicemail_enabled=True, voicemail_pin="4821")
    assert 'Require From Same Extension off (was "yes")' in str(failed.value)
    assert 'VmX Locater, unavail (was "enabled")' in str(failed.value)
    assert "4821" not in str(failed.value)


async def test_voicemail_is_turned_on_for_an_extension_without_a_mailbox(pbx) -> None:
    """E587: FreePBX answers the question for a mailbox that is not there with HTTP 400 and
    no reason, and voicemail could not be turned on (lab, 2026-12-22)."""
    _with_extension(pbx)
    before = _state(pbx)["astdb"]

    answer = await _change(pbx, voicemail_enabled=True, voicemail_pin="4821")

    assert pbx.mailboxes["7921"]["password"] == "4821"
    assert answer is not None and answer["message"] == UPDATED
    assert pbx.astdb.entries == before


async def test_a_mailbox_that_cannot_be_read_gets_no_new_pin(pbx) -> None:
    """E587: its settings would be lost."""
    _with_a_mailbox(pbx)
    pbx.errors["fetchVoiceMail"] = "no scope"
    with pytest.raises(FreePBXApiError, match="no scope"):
        await _change(pbx, name="Lobby", voicemail_enabled=True, voicemail_pin="4821")
    assert pbx.writes == [] and pbx.astdb.written == []


async def test_a_mailbox_in_another_context_is_not_doubled(pbx) -> None:
    """E587: FreePBX's API writes in the context "default" only."""
    _with_a_mailbox(pbx, context="sales")
    with pytest.raises(FreePBXApiError, match="default voicemail context"):
        await _change(pbx, name="Lobby", voicemail_enabled=True, voicemail_pin="4821")
    assert pbx.writes == []


async def test_creating_a_number_that_exists_changes_nothing(pbx) -> None:
    """E587: FreePBX refuses it before it writes."""
    _with_extension(pbx)
    before = _state(pbx)
    with pytest.raises(FreePBXApiError, match="already in use"):
        await client_of(pbx).create_extension("7921", {"name": "Lobby", "email": "a@example.test"})
    assert _state(pbx) == before
