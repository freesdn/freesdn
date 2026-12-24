# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreePBX writes, replayed from recordings of the REAL lab PBX (FreePBX 17).

Each scenario is a lifecycle as the staged appliers run it
(``services/adapter_freepbx_*.py``: the adapter's write with ``force=True`` inside the
apply window that ``AdapterStagingService.apply_change`` opens): create, read back,
update, read back, delete, read back gone; ``reload`` is FreeSDN's Apply Config. Replay
checks every request body against the one the PBX accepted (tests/fixtures_harness, its
aiohttp path), so a payload change fails here: the ring-group delete's number sent as a
string (fixed in 9f7194da4) would have.

RECORD ONLY AGAINST THE DISPOSABLE LAB PBX (VM 1056; take a snapshot first). Besides
FREESDN_RECORD_FIXTURES=1 and FREESDN_CASSETTE_DIR (off-repo) it needs
FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME / FREESDN_RECORD_PASSWORD (the PBX's API
application: client id and secret) and FREESDN_RECORD_WRITES set to the same host.
Objects use extensions 7911, 7912 and 7914, ring group 7961 and DID 5550107911, named
"fsdn cassette"; a leftover from an interrupted recording is removed first.
``other_defaults`` also needs the PBX's AMI login, FREESDN_RECORD_PEER_USERNAME and
FREESDN_RECORD_PEER_PASSWORD (write permission "system"), and changes two of FreePBX's
Advanced Settings for a moment.

Absent cassettes skip (public CI). The fake-PBX test at the bottom records and replays
every scenario against a loopback stand-in, so the scenarios run in CI too.
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from app.adapters.apply_context import apply_window
from app.adapters.freepbx import FreePBXAdapter
from tests.adapters._cassette_adapter import require_lab_write_target
from tests.adapters._freepbx_fake import FakeAstdb, FakeFreePbx, client_of
from tests.fixtures_harness import recording_enabled, use_cassette
from tests.fixtures_harness.ami_cassette import use_ami_cassette

EXT, EXT2, RG, DID = "7911", "7912", "7961", "5550107911"
EXT_DEFAULTS = "7914"
ROUTE = f"{DID}/"  # FreePBX's id for a route with any caller ID
CALLER = "5550107912"
VIP_ROUTE = f"{DID}/{CALLER}"
BLACKHOLE = "app-blackhole,hangup,1"
IGNORED = ("client_id",)  # recorded as the lab's (scrubbed); a replay sends "replay"

Scenario = Callable[[Any], Awaitable[None]]


def _named(rows: Any, key: str, value: str) -> dict[str, Any] | None:
    for row in rows or []:
        if isinstance(row, dict) and str(row.get(key)) == value:
            return row
    return None


async def _no_extension(pbx: Any, number: str) -> None:
    got = await pbx.get_extension(number)
    if got.success and got.data:
        assert (await pbx.delete_extension(number, force=True)).success


async def extension_lifecycle(pbx: Any) -> None:
    await _no_extension(pbx, EXT)
    made = await pbx.create_extension(EXT, {"name": "fsdn cassette", "email": ""}, force=True)
    assert made.success, made.error
    assert (await pbx.get_extension(EXT)).data["name"] == "fsdn cassette"
    secret = await pbx.read_extension_secret(EXT)
    changed = await pbx.update_extension(EXT, {"name": "fsdn cassette b"}, force=True)
    assert changed.success, changed.error
    assert (await pbx.get_extension(EXT)).data["name"] == "fsdn cassette b"
    # E587: a rename made a new one, and the phone could not log in. Not in the message.
    same = bool(secret) and await pbx.read_extension_secret(EXT) == secret
    assert same, "the extension has another SIP secret after a rename"
    assert (await pbx.delete_extension(EXT, force=True)).success
    assert (await pbx.get_extension(EXT)).data is None


async def _extension_user(pbx: Any, number: str) -> dict[str, Any]:
    """The extension as FreePBX keeps it (coreuser): name, voicemail and Outbound CID."""
    data = await pbx._rest._graphql(
        "query($id: ID!){ fetchExtension(extensionId: $id){ status "
        "user { name voicemail outboundCid } } }",
        variables={"id": number},
        idempotent=True,
    )
    return ((data or {}).get("fetchExtension") or {}).get("user") or {}


def _shown(user: dict[str, Any]) -> tuple[Any, Any, Any]:
    return user.get("name"), user.get("outboundCid"), user.get("voicemail")


async def _pin_is(pbx: Any, number: str, pin: str) -> None:
    """The voicemail PIN as FreePBX keeps it; compared only while recording (a cassette
    holds it redacted)."""
    data = await pbx._rest._graphql(
        "query($id: ID!){ fetchVoiceMail(extensionId: $id){ status password } }",
        variables={"id": number},
        idempotent=True,
    )
    found = (data or {}).get("fetchVoiceMail") or {}
    assert found.get("status") is True
    if recording_enabled():
        assert found.get("password") == pin


async def extension_settings_lifecycle(pbx: Any) -> None:
    """FreeSDN's own names (ExtensionCreate / ExtensionUpdate, as the extension routes
    pass them) reach FreePBX and read back there (12-21: they matched none before)."""
    await _no_extension(pbx, EXT)
    made = await pbx.create_extension(
        EXT,
        {"extension_number": EXT, "display_name": "fsdn cassette",
         "caller_id_name": "fsdn cassette", "caller_id_number": DID,
         "voicemail_enabled": True, "voicemail_pin": EXT, "password": None, "settings": {}},
        force=True,
    )
    assert made.success, made.error
    shown = _shown(await _extension_user(pbx, EXT))
    assert shown == ("fsdn cassette", f'"fsdn cassette" <{DID}>', "default"), shown
    await _pin_is(pbx, EXT, EXT)
    changed = await pbx.update_extension(
        EXT,
        {"display_name": "fsdn cassette b", "caller_id_name": "fsdn cassette b",
         "caller_id_number": DID, "voicemail_enabled": False},
        force=True,
    )
    assert changed.success, changed.error
    shown = _shown(await _extension_user(pbx, EXT))
    assert shown == ("fsdn cassette b", f'"fsdn cassette b" <{DID}>', "novm"), shown
    # voicemail back on with a new PIN, then on again without one: the PIN stays
    changed = await pbx.update_extension(
        EXT, {"voicemail_enabled": True, "voicemail_pin": EXT2}, force=True
    )
    assert changed.success, changed.error
    assert _shown(await _extension_user(pbx, EXT))[2] == "default"
    await _pin_is(pbx, EXT, EXT2)
    changed = await pbx.update_extension(EXT, {"voicemail_enabled": True}, force=True)
    assert changed.success, changed.error
    assert _shown(await _extension_user(pbx, EXT))[2] == "default"
    await _pin_is(pbx, EXT, EXT2)
    # off, then on without a PIN: refused unsent (enableVoiceMail requires one)
    assert (await pbx.update_extension(EXT, {"voicemail_enabled": False}, force=True)).success
    refused = await pbx.update_extension(EXT, {"voicemail_enabled": True}, force=True)
    assert not refused.success and "only with a PIN" in (refused.error or "")
    assert _shown(await _extension_user(pbx, EXT))[2] == "novm"
    assert (await pbx.delete_extension(EXT, force=True)).success
    assert (await pbx.get_extension(EXT)).data is None
    # a create with voicemail on and no PIN: FreePBX answered success and made no
    # voicemail (12-21), so it is refused unsent
    refused = await pbx.create_extension(
        EXT,
        {"extension_number": EXT, "display_name": "fsdn cassette", "caller_id_name": None,
         "caller_id_number": None, "voicemail_enabled": True, "voicemail_pin": None,
         "password": None, "settings": {}},
        force=True,
    )
    assert not refused.success and "only with a PIN" in (refused.error or "")
    assert (await pbx.get_extension(EXT)).data is None


async def ring_group_lifecycle(pbx: Any) -> None:
    await _no_extension(pbx, EXT2)
    left = await pbx.get_ring_group(RG)
    if left.success:
        assert (await pbx.delete_ring_group(RG, force=True)).success
    made = await pbx.create_extension(EXT2, {"name": "fsdn cassette", "email": ""}, force=True)
    assert made.success, made.error
    made = await pbx.create_ring_group(
        {"groupNumber": RG, "description": "fsdn cassette", "strategy": "ringall",
         "extensionList": EXT2, "grptime": 35},
        force=True,
    )
    assert made.success, made.error
    got = await pbx.get_ring_group(RG)
    assert got.success, got.error
    assert got.data["description"] == "fsdn cassette" and got.data["groupList"] == EXT2
    assert str(got.data["groupTime"]) == "35"
    changed = await pbx.update_ring_group(RG, {"description": "fsdn cassette b"}, force=True)
    assert changed.success, changed.error
    assert (await pbx.get_ring_group(RG)).data["description"] == "fsdn cassette b"
    gone = await pbx.delete_ring_group(RG, force=True)
    assert gone.success, gone.error
    assert (await pbx.get_ring_group(RG)).error_code == "NOT_FOUND"
    assert (await pbx.delete_extension(EXT2, force=True)).success


async def _routes(pbx: Any) -> dict[str, dict[str, Any]]:
    listed = await pbx.list_dids()
    assert listed.success, listed.error
    return {str(row["id"]): row for row in listed.data or []}


async def inbound_route_lifecycle(pbx: Any) -> None:
    """E580: a changed description leaves every other field as it was; a caller ID given to
    the route is a new route with all of them, and never the place another route has."""
    for left in (ROUTE, VIP_ROUTE):
        if left in await _routes(pbx):
            assert (await pbx.delete_did(left, force=True)).success
    settings = {
        "alertinfo": "ring3", "grppre": "fsdn: ", "ringing": True, "delay_answer": 2,
        "pricid": True, "privacyman": True, "pmmaxretries": "5", "pmminlength": "7",
        "rvolume": "8", "mohclass": "default", "reversal": False, "fanswer": False,
    }
    made = await pbx.create_did(
        {"extension": DID, "description": "fsdn cassette", "destination": BLACKHOLE, **settings},
        force=True,
    )
    assert made.success, made.error
    first = (await _routes(pbx))[ROUTE]
    assert {key: first[key] for key in settings} == settings

    changed = await pbx.update_did(
        ROUTE, {"description": "fsdn cassette b", "destination": BLACKHOLE}, force=True
    )
    assert changed.success, changed.error
    assert (await _routes(pbx))[ROUTE] == {**first, "description": "fsdn cassette b"}

    changed = await pbx.update_did(ROUTE, {"cidnum": CALLER, "destination": BLACKHOLE}, force=True)
    assert changed.success, changed.error
    routes = await _routes(pbx)
    vip = {**first, "description": "fsdn cassette b", "id": VIP_ROUTE, "cidnum": CALLER}
    assert ROUTE not in routes and routes[VIP_ROUTE] == vip

    made = await pbx.create_did(
        {"extension": DID, "description": "fsdn cassette c", "destination": BLACKHOLE}, force=True
    )
    assert made.success, made.error
    before = await _routes(pbx)
    taken = await pbx.update_did(VIP_ROUTE, {"cidnum": "", "destination": BLACKHOLE}, force=True)
    assert not taken.success and taken.error_code == "CONFLICT", taken.error
    assert await _routes(pbx) == before

    for route in (ROUTE, VIP_ROUTE):
        gone = await pbx.delete_did(route, force=True)
        assert gone.success, gone.error
    assert not {ROUTE, VIP_ROUTE} & set(await _routes(pbx))


async def blanked_fields(pbx: Any) -> None:
    """A blank clears an outbound caller ID and a description on the PBX, and a rename
    keeps the caller ID (E439: the blanks were dropped before sending)."""
    await _no_extension(pbx, EXT)
    if (await pbx.get_ring_group(RG)).success:
        assert (await pbx.delete_ring_group(RG, force=True)).success
    if _named((await pbx.list_dids()).data, "extension", DID):
        assert (await pbx.delete_did(ROUTE, force=True)).success
    shown = f'"fsdn cassette" <{DID}>'
    made = await pbx.create_extension(
        EXT, {"name": "fsdn cassette", "email": "", "outboundcid": shown}, force=True
    )
    assert made.success, made.error
    renamed = await pbx.update_extension(EXT, {"name": "fsdn cassette b"}, force=True)
    assert renamed.success, renamed.error
    row = (await pbx.get_extension(EXT)).data
    assert (row["name"], row["outboundcid"]) == ("fsdn cassette b", shown)
    cleared = await pbx.update_extension(EXT, {"outboundCid": ""}, force=True)
    assert cleared.success, cleared.error
    row = (await pbx.get_extension(EXT)).data
    assert (row["name"], row["outboundcid"]) == ("fsdn cassette b", "")

    made = await pbx.create_ring_group(
        {"groupNumber": RG, "description": "fsdn cassette", "strategy": "ringall",
         "extensionList": EXT},
        force=True,
    )
    assert made.success, made.error
    cleared = await pbx.update_ring_group(RG, {"description": ""}, force=True)
    assert cleared.success, cleared.error
    group = (await pbx.get_ring_group(RG)).data
    assert not group["description"] and group["groupList"] == EXT
    assert (await pbx.delete_ring_group(RG, force=True)).success

    set_there = {
        "alertinfo": "ring3", "grppre": "fsdn: ", "mohclass": "default", "delay_answer": 2,
        "ringing": True, "pmmaxretries": "5", "pmminlength": "7", "rvolume": "8",
    }
    made = await pbx.create_did(
        {"extension": DID, "description": "fsdn cassette", "destination": BLACKHOLE, **set_there},
        force=True,
    )
    assert made.success, made.error
    # one field cleared: the others stay
    cleared = await pbx.update_did(ROUTE, {"grppre": "", "destination": BLACKHOLE}, force=True)
    assert cleared.success, cleared.error
    route = (await _routes(pbx))[ROUTE]
    assert {key: route[key] for key in set_there} == {**set_there, "grppre": ""}
    blanks = dict.fromkeys(("description", *set_there), "")
    cleared = await pbx.update_did(ROUTE, {**blanks, "destination": BLACKHOLE}, force=True)
    assert cleared.success, cleared.error
    route = (await _routes(pbx))[ROUTE]
    numbers = ("pmmaxretries", "pmminlength")
    assert not any(route[key] for key in blanks if key not in numbers), route
    assert [route[key] for key in numbers] == ["3", "10"]
    assert (await pbx.delete_did(ROUTE, force=True)).success
    assert (await pbx.delete_extension(EXT, force=True)).success
    assert (await pbx.get_extension(EXT)).data is None


#: FreePBX's Advanced Settings that a changed extension's settings are reset to, the entry of
#: Asterisk's database each fills, and another value than the lab PBX has.
OTHER_DEFAULTS = {
    "CONCURRENCYLIMITDEFAULT": ("concurrency_limit", "5"),
    "CFRINGTIMERDEFAULT": ("cfringtimer", "30"),
}


async def other_defaults(pbx: Any) -> None:
    """E587, review: a rename on a PBX whose Advanced Settings are not FreePBX's own keeps the
    extension's concurrency limit and call forward ring time. The two are changed for the
    length of the rename and put back. Needs AMI, so it is a test of its own."""

    async def _default(keyword: str) -> str:
        data = await pbx._rest._graphql(
            "query($keyword: String!){ fetchAdvanceSetting(keyword: $keyword){ status value } }",
            variables={"keyword": keyword},
            idempotent=True,
        )
        return str(data["fetchAdvanceSetting"]["value"])

    async def _set_default(keyword: str, value: str) -> None:
        data = await pbx._rest._graphql(
            "mutation($input: updateSettingsInput!){ updateAdvanceSettings(input: $input)"
            "{ status message } }",
            variables={"input": {"keyword": keyword, "value": value}},
        )
        assert data["updateAdvanceSettings"]["status"] is True, data
        assert await _default(keyword) == value

    async def _entries() -> list[str | None]:
        return [
            await pbx._ami.database_get("AMPUSER", f"{EXT_DEFAULTS}/{entry}")
            for entry, _ in OTHER_DEFAULTS.values()
        ]

    await _no_extension(pbx, EXT_DEFAULTS)
    made = await pbx.create_extension(
        EXT_DEFAULTS, {"name": "fsdn cassette", "email": ""}, force=True
    )
    assert made.success, made.error
    entries = await _entries()
    before = {keyword: await _default(keyword) for keyword in OTHER_DEFAULTS}
    try:
        for keyword, (_, other) in OTHER_DEFAULTS.items():
            assert before[keyword] != other
            await _set_default(keyword, other)
        known = await pbx._rest._advanced_defaults()
        assert known == dict(OTHER_DEFAULTS.values())
        renamed = await pbx.update_extension(EXT_DEFAULTS, {"name": "fsdn cassette b"}, force=True)
    finally:
        for keyword, value in before.items():
            await _set_default(keyword, value)
    assert renamed.success, renamed.error
    assert (await pbx.get_extension(EXT_DEFAULTS)).data["name"] == "fsdn cassette b"
    assert await _entries() == entries
    assert (await pbx.delete_extension(EXT_DEFAULTS, force=True)).success


async def reload(pbx: Any) -> None:
    done = await pbx.reload_pbx_config(force=True)
    assert done.success, done.error


SCENARIOS: list[tuple[str, Scenario]] = [
    ("extension_lifecycle", extension_lifecycle),
    ("extension_settings_lifecycle", extension_settings_lifecycle),
    ("ring_group_lifecycle", ring_group_lifecycle),
    ("inbound_route_lifecycle", inbound_route_lifecycle),
    ("blanked_fields", blanked_fields),
    ("reload", reload),
]


def _adapter() -> FreePBXAdapter:
    recording = recording_enabled()
    return FreePBXAdapter(
        host=os.environ["FREESDN_RECORD_HOST"] if recording else "freepbx.invalid",
        username="",
        password="",
        ami_username=os.environ.get("FREESDN_RECORD_PEER_USERNAME") if recording else "replay",
        ami_secret=os.environ.get("FREESDN_RECORD_PEER_PASSWORD") if recording else "replay",
        web_port=int(os.environ.get("FREESDN_RECORD_PORT", "443")) if recording else 443,
        use_ssl=os.environ.get("FREESDN_RECORD_USE_SSL", "true") != "false",
        verify_ssl=False,
        api_client_id=os.environ.get("FREESDN_RECORD_USERNAME") if recording else "replay",
        api_client_secret=os.environ.get("FREESDN_RECORD_PASSWORD") if recording else "replay",
    )


async def _run(name: str, scenario: Scenario) -> None:
    with use_cassette(f"freepbx/write_{name}", verify_ssl=False, ignore_body_keys=IGNORED):
        pbx = _adapter()
        # The writes go through the API application (the REST client); AMI and ARI are other
        # ports and accounts. What an extension change puts back over AMI (E587) is recorded
        # in test_freepbx_ami_cassette.py: here every setting is FreePBX's default already.
        await pbx._rest.connect()
        pbx._ami = FakeAstdb()
        for number in (EXT, EXT2):
            pbx._ami.set_defaults(number)
        try:
            with apply_window():
                await scenario(pbx)
        finally:
            await pbx._rest.disconnect()


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_write_lifecycle_replays(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    await _run(name, scenario)


async def test_write_lifecycle_other_defaults_replays() -> None:
    """``other_defaults`` over both interfaces, each with a cassette of its own."""
    require_lab_write_target()
    if recording_enabled() and not os.environ.get("FREESDN_RECORD_PEER_USERNAME"):
        pytest.skip("needs the PBX's AMI login: FREESDN_RECORD_PEER_USERNAME / _PASSWORD")
    with (
        use_cassette(
            "freepbx/write_other_defaults", verify_ssl=False, ignore_body_keys=IGNORED
        ),
        use_ami_cassette("freepbx/ami_other_defaults"),
    ):
        pbx = _adapter()
        await pbx._rest.connect()
        await pbx._ami.connect()
        try:
            with apply_window():
                await other_defaults(pbx)
        finally:
            await pbx._ami.disconnect()
            await pbx._rest.disconnect()


# ---- the scenarios against a loopback stand-in for the PBX (runs in CI) -------------


async def test_other_defaults_against_a_fake_pbx() -> None:
    device = FakeFreePbx()
    pbx = _adapter()
    pbx._rest, pbx._ami = client_of(device), device.astdb
    pbx._rest._api_available = True
    with apply_window():
        await other_defaults(pbx)
    assert device.users == {}
    assert device.astdb.advanced == {"CONCURRENCYLIMITDEFAULT": "3", "CFRINGTIMERDEFAULT": "0"}


class _FakePbx(FakeFreePbx):
    """FreePBX 17's API application over HTTP."""

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/admin/api/api/token", self.token)
        app.router.add_post("/admin/api/api/gql", self.gql)
        return app

    async def token(self, request: web.Request) -> web.Response:
        form = await request.post()
        if form.get("client_secret") != "lab-secret":
            return web.Response(status=401)
        return web.json_response({"access_token": "tok-123", "expires_in": 3600})

    async def gql(self, request: web.Request) -> web.Response:
        if request.headers.get("Authorization") != "Bearer tok-123":
            return web.Response(status=401)
        body = await request.json()
        answer = self.answer(body["query"], body.get("variables") or {})
        return web.json_response(answer, status=400 if "errors" in answer else 200)


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_scenarios_record_and_replay_against_a_fake_pbx(
    name: str, scenario: Scenario, tmp_path, monkeypatch, loopback_devices_allowed
) -> None:
    import tests.fixtures_harness as harness

    device = _FakePbx()
    server = TestServer(device.app(), host="127.0.0.1")
    await server.start_server()
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_HOST", "127.0.0.1")
    monkeypatch.setenv("FREESDN_RECORD_PORT", str(server.port))
    monkeypatch.setenv("FREESDN_RECORD_USE_SSL", "false")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "lab-client")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "lab-secret")
    # The PBX is on loopback here: allow it at setup (loopback_devices_allowed covers
    # connect time).
    monkeypatch.setattr("app.adapters.base.validate_host", lambda host, **_kw: host)

    # Without the explicit write target, recording refuses (skips) before any call.
    monkeypatch.delenv("FREESDN_RECORD_WRITES", raising=False)
    with pytest.raises(pytest.skip.Exception, match="never production"):
        require_lab_write_target()
    monkeypatch.setenv("FREESDN_RECORD_WRITES", "127.0.0.1")
    try:
        await _run(name, scenario)
    finally:
        await server.close()
    # the lifecycle cleaned up
    assert device.users == device.groups == device.routes == {}
    assert device.reloads == (1 if name == "reload" else 0)
    raw = (tmp_path / "freepbx" / f"write_{name}.json").read_text(encoding="utf-8")
    for secret in ("lab-secret", "tok-123", "lab-client", "made-by-the-pbx"):
        assert secret not in raw, secret

    # ... and the recording replays without the PBX.
    for env in ("FREESDN_RECORD_FIXTURES", "FREESDN_RECORD_WRITES"):
        monkeypatch.delenv(env)
    for env in harness._LOGIN_ENVS:
        monkeypatch.delenv(env, raising=False)
    await _run(name, scenario)
