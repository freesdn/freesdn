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
Objects use extensions 7911-7912, ring group 7961 and DID 5550107911, named
"fsdn cassette"; a leftover from an interrupted recording is removed first.

Absent cassettes skip (public CI). The fake-PBX test at the bottom records and replays
every scenario against a loopback stand-in, so the scenarios run in CI too.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from app.adapters.apply_context import apply_window
from app.adapters.freepbx import FreePBXAdapter
from tests.adapters._cassette_adapter import require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

EXT, EXT2, RG, DID = "7911", "7912", "7961", "5550107911"
ROUTE = f"{DID}/"  # FreePBX's id for a route with any caller ID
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
    changed = await pbx.update_extension(EXT, {"name": "fsdn cassette b"}, force=True)
    assert changed.success, changed.error
    assert (await pbx.get_extension(EXT)).data["name"] == "fsdn cassette b"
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
         "extensionList": EXT2},
        force=True,
    )
    assert made.success, made.error
    got = await pbx.get_ring_group(RG)
    assert got.success, got.error
    assert got.data["description"] == "fsdn cassette" and got.data["groupList"] == EXT2
    changed = await pbx.update_ring_group(RG, {"description": "fsdn cassette b"}, force=True)
    assert changed.success, changed.error
    assert (await pbx.get_ring_group(RG)).data["description"] == "fsdn cassette b"
    gone = await pbx.delete_ring_group(RG, force=True)
    assert gone.success, gone.error
    assert (await pbx.get_ring_group(RG)).error_code == "NOT_FOUND"
    assert (await pbx.delete_extension(EXT2, force=True)).success


async def inbound_route_lifecycle(pbx: Any) -> None:
    if _named((await pbx.list_dids()).data, "extension", DID):
        assert (await pbx.delete_did(ROUTE, force=True)).success
    made = await pbx.create_did(
        {"extension": DID, "description": "fsdn cassette", "destination": BLACKHOLE}, force=True
    )
    assert made.success, made.error
    route = _named((await pbx.list_dids()).data, "extension", DID)
    assert route is not None and route["description"] == "fsdn cassette"
    assert route["id"] == ROUTE
    changed = await pbx.update_did(
        ROUTE, {"description": "fsdn cassette b", "destination": BLACKHOLE}, force=True
    )
    assert changed.success, changed.error
    route = _named((await pbx.list_dids()).data, "extension", DID)
    assert route is not None and route["description"] == "fsdn cassette b"
    gone = await pbx.delete_did(ROUTE, force=True)
    assert gone.success, gone.error
    assert _named((await pbx.list_dids()).data, "extension", DID) is None


async def reload(pbx: Any) -> None:
    done = await pbx.reload_pbx_config(force=True)
    assert done.success, done.error


SCENARIOS: list[tuple[str, Scenario]] = [
    ("extension_lifecycle", extension_lifecycle),
    ("extension_settings_lifecycle", extension_settings_lifecycle),
    ("ring_group_lifecycle", ring_group_lifecycle),
    ("inbound_route_lifecycle", inbound_route_lifecycle),
    ("reload", reload),
]


def _adapter() -> FreePBXAdapter:
    recording = recording_enabled()
    return FreePBXAdapter(
        host=os.environ["FREESDN_RECORD_HOST"] if recording else "freepbx.invalid",
        username="",
        password="",
        web_port=int(os.environ.get("FREESDN_RECORD_PORT", "443")) if recording else 443,
        use_ssl=os.environ.get("FREESDN_RECORD_USE_SSL", "true") != "false",
        verify_ssl=False,
        api_client_id=os.environ.get("FREESDN_RECORD_USERNAME") if recording else "replay",
        api_client_secret=os.environ.get("FREESDN_RECORD_PASSWORD") if recording else "replay",
    )


async def _run(name: str, scenario: Scenario) -> None:
    with use_cassette(f"freepbx/write_{name}", verify_ssl=False, ignore_body_keys=IGNORED):
        pbx = _adapter()
        # The writes need only the API application (the REST client); AMI and ARI are
        # other ports and accounts, not part of a staged config write.
        await pbx._rest.connect()
        try:
            with apply_window():
                await scenario(pbx)
        finally:
            await pbx._rest.disconnect()


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_write_lifecycle_replays(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    await _run(name, scenario)


# ---- the scenarios against a loopback stand-in for the PBX (runs in CI) -------------


class _FakePbx:
    """Just enough of FreePBX 17's API application for the scenarios above, with the
    input types the real schema enforces where they differ (DeleteRingGroupInput)."""

    def __init__(self) -> None:
        self.extensions: dict[str, str] = {}
        self.users: dict[str, dict[str, Any]] = {}
        self.pins: dict[str, str | None] = {}
        self.groups: dict[str, dict[str, Any]] = {}
        self.routes: dict[str, dict[str, Any]] = {}
        self.reloads = 0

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
        field = re.search(r"\{\s*(\w+)", body["query"]).group(1)
        inp = (body.get("variables") or {}).get("input") or {}
        ok = {"status": True, "message": "done"}
        if field == "fetchAllExtensions":
            if not self.extensions:  # FreePBX answers an empty list this way
                return web.json_response(
                    {"errors": [{"message": "Sorry unable to find extensions"}]}, status=400
                )
            rows = [{"id": n, "extensionId": n, "user": {
                        "name": name,
                        "voicemail": (self.users.get(n) or {}).get("voicemail", "novm")}}
                    for n, name in self.extensions.items()]
            return self._data(field, {"status": True, "totalCount": len(rows), "extension": rows})
        if field in ("addExtension", "updateExtension"):
            number = str(inp["extensionId"])
            self.extensions[number] = inp.get("name") or self.extensions.get(number, "")
            user = self.users.setdefault(number, {"voicemail": "novm", "outboundCid": ""})
            user["name"] = self.extensions[number]
            user["outboundCid"] = inp.get("outboundCid", user["outboundCid"])
            if "vmEnable" in inp:
                user["voicemail"] = "default" if inp["vmEnable"] else "novm"
            self.pins[number] = inp.get("vmPassword", self.pins.get(number))
            return self._data(field, ok)
        if field in ("enableVoiceMail", "disableVoiceMail"):
            if field == "enableVoiceMail" and "password" not in inp:
                return web.json_response({"errors": [{"message": (
                    'Variable "$input" got invalid value; Field "password" of required type '
                    '"String!" was not provided.')}]})
            number = str(inp["extensionId"])
            on = field == "enableVoiceMail"
            self.users[number]["voicemail"] = "default" if on else "novm"
            self.pins[number] = inp.get("password", self.pins.get(number))
            return self._data(field, ok)
        if field == "fetchVoiceMail":
            number = str((body.get("variables") or {}).get("id"))
            return self._data(field, {"status": True, "password": self.pins.get(number)})
        if field == "fetchExtension":
            number = str((body.get("variables") or {}).get("id"))
            return self._data(field, {"status": True, "user": self.users.get(number)})
        if field == "deleteExtension":
            self.extensions.pop(str(inp["extensionId"]))
            self.users.pop(str(inp["extensionId"]), None)
            return self._data(field, ok)
        if field == "fetchAllRingGroups":
            if not self.groups:
                return web.json_response(
                    {"errors": [{"message": "Sorry, unable to find any ringgroup"}]}, status=400
                )
            return self._data(field, {"ringgroups": list(self.groups.values()),
                                      "totalCount": len(self.groups), "status": True})
        if field == "addRingGroup":
            number = str(inp["groupNumber"])
            self.groups[number] = {"id": number, "groupNumber": int(number),
                                   "description": inp["description"],
                                   "groupList": inp["extensionList"],
                                   "strategy": inp["strategy"]}
            return self._data(field, ok)
        if field == "updateRingGroup":
            self.groups[str(inp["groupNumber"])]["description"] = inp["description"]
            return self._data(field, ok)
        if field == "deleteRingGroup":
            number = inp["groupNumber"]
            if type(number) is not int:  # DeleteRingGroupInput.groupNumber: Int!
                return web.json_response({"errors": [{"message": (
                    f'Variable "$input" got invalid value {json.dumps(number)} at '
                    '"input.groupNumber"; Int cannot represent non-integer value')}]})
            self.groups.pop(str(number))
            return self._data(field, ok)
        if field == "allInboundRoutes":
            return self._data(field, {"inboundRoutes": list(self.routes.values()),
                                      "totalCount": len(self.routes)})
        if field in ("addInboundRoute", "updateInboundRoute"):
            old = f"{inp.get('oldExtension', inp['extension'])}/{inp.get('oldCidnum', '')}"
            self.routes.pop(old, None)
            rid = f"{inp['extension']}/{inp.get('cidnum', '')}"
            self.routes[rid] = {"id": rid, "extension": inp["extension"],
                                "cidnum": inp.get("cidnum", ""),
                                "description": inp.get("description", "")}
            return self._data(field, ok)
        if field == "removeInboundRoute":
            self.routes.pop(str(inp["id"]))
            return self._data(field, ok)
        if field == "doreload":
            self.reloads += 1
            return self._data(field, ok)
        return web.json_response({"errors": [{"message": f"no field {field}"}]})

    @staticmethod
    def _data(field: str, value: Any) -> web.Response:
        return web.json_response({"data": {field: value}})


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
    monkeypatch.setattr("app.adapters.base.validate_host", lambda host: host)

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
    assert device.extensions == device.groups == device.routes == {}
    assert device.reloads == (1 if name == "reload" else 0)
    raw = (tmp_path / "freepbx" / f"write_{name}.json").read_text(encoding="utf-8")
    for secret in ("lab-secret", "tok-123", "lab-client"):
        assert secret not in raw, secret

    # ... and the recording replays without the PBX.
    for env in ("FREESDN_RECORD_FIXTURES", "FREESDN_RECORD_WRITES"):
        monkeypatch.delenv(env)
    for env in harness._LOGIN_ENVS:
        monkeypatch.delenv(env, raising=False)
    await _run(name, scenario)
