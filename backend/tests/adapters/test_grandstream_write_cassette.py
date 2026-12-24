# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Grandstream phone writes and reads, replayed from recordings of the REAL lab phone
(GXP2170, firmware 1.0.11.106).

Each scenario is a lifecycle as a staged apply runs it (the adapter's write with
``force=True`` inside ``apply_window``): write, read back on the phone, undo, read back.
Replay checks every request body against the one the phone accepted
(tests/fixtures_harness, its aiohttp path), so a change to what FreeSDN sends fails here:
the key P-values the adapter used to write (no key ever changed, 86bb3bfab) would have.

* ``line_key``: key 7 made a BLF key for 7921 through the phone's key table, read back,
  then the saved table put back and read back identical.
* ``display_label``: account 1's screen label (P270) through ``set_phone_config``, read
  back, put back.
* ``provision_brightness``: the screen brightness through ``provision_phone`` (the
  direct push), read back, put back. The phone's own ring volume goes with it, and its
  network section says DHCP, as the lab phone is.
* ``sip_account``: account 2 (registered as 7921 on the lab FreePBX) pushed through
  ``configure_sip_account`` with a new display name, read back, pushed again with the old
  one; the account name it also writes is cleared again through ``set_phone_config``
  (the line had none), and the line is registered at the end. The secret is the PBX's
  own for 7921 (FREESDN_RECORD_SIP_SECRET at record time); the harness stores P406 as
  REDACTED and scrubs the value wherever else it would land.
* ``reads``: what the phone pages and the status poll read, no write: the phone's model,
  firmware, MAC and uptime, its two lab lines (7920 and 7921) registered, its state, the
  device record discovery builds, the configuration read, the web UI's account list and
  the per-line state.
* ``reboot``: ``reboot_phone``; the phone is away for about two minutes after it.

RECORD ONLY AGAINST THE LAB PHONE (10.250.20.31). Besides FREESDN_RECORD_FIXTURES=1 and
FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST (the phone),
FREESDN_RECORD_USERNAME / FREESDN_RECORD_PASSWORD (its admin login) and
FREESDN_RECORD_WRITES set to the same host, and FREESDN_RECORD_SIP_SECRET for
``sip_account``. Key 7 must be unused when recording starts.

Absent cassettes skip (public CI). The fake-phone test at the bottom records and replays
every scenario against a loopback stand-in, so the scenarios run in CI too.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from app.adapters.apply_context import apply_window
from app.adapters.grandstream.adapter import GrandstreamAdapter
from app.adapters.grandstream.constants import sip_account_p_values
from app.adapters.grandstream.models import LineKeyConfig, LineKeyMode, PhoneConfig
from tests.adapters._cassette_adapter import require_lab_write_target
from tests.fixtures_harness import recording_enabled, sanitize_data, use_cassette

MAC = "00:0b:82:00:00:01"  # the adapter's key for the phone; never sent to it
KEY, BLF_TO = 7, "7921"
SIP_ACCOUNT, SIP_EXTENSION = 2, "7921"  # the lab phone's second line
# The login challenge's body is sha256(username): the lab's at record, "admin" at replay.
IGNORED = ("access",)

Scenario = Callable[[GrandstreamAdapter], Awaitable[None]]


async def _client(adapter: GrandstreamAdapter) -> Any:
    return await adapter._get_or_connect(MAC)


async def line_key(adapter: GrandstreamAdapter) -> None:
    client = await _client(adapter)
    before = await client.get_line_keys()
    assert before[KEY - 1]["TypeMode"] == -1, f"key {KEY} must be unused to record"
    blf = LineKeyConfig(key_index=KEY, mode=LineKeyMode.BLF, value=BLF_TO, label=BLF_TO)
    done = await adapter.configure_blf_keys(MAC, [blf], force=True)
    assert done.success, done.error
    row = (await client.get_line_keys())[KEY - 1]
    assert (row["TypeMode"], row["ValueName"], row["Description"]) == (3, BLF_TO, BLF_TO)
    back = await adapter.restore_line_keys(MAC, done.data["before"], force=True)
    assert back.success, back.error
    assert await client.get_line_keys() == before


async def display_label(adapter: GrandstreamAdapter) -> None:
    client = await _client(adapter)
    label = (await client.get_config(["270"]))["270"]
    changed = await adapter.set_phone_config(MAC, {"P270": label + "-fsdn"}, force=True)
    assert changed.success, changed.error
    assert (await client.get_config(["270"]))["270"] == label + "-fsdn"
    assert (await adapter.set_phone_config(MAC, {"P270": label}, force=True)).success
    assert (await client.get_config(["270"]))["270"] == label


async def provision_brightness(adapter: GrandstreamAdapter) -> None:
    client = await _client(adapter)
    shown = ["334", "8352", "8"]
    before = await client.get_config(shown)
    assert before["8"] == "0", "the scenario's config says DHCP: the phone must be on DHCP"
    level, ring = int(before["334"]), int(before["8352"] or 5)
    for brightness in (90 if level != 90 else 80, level):
        config = PhoneConfig(ring_volume=ring, lcd_brightness=brightness)
        done = await adapter.provision_phone(MAC, config, force=True)
        assert done.success and done.data["direct_push"] is True, done.error
        assert (await client.get_config(["334"]))["334"] == str(brightness)
    assert await client.get_config(shown) == before


async def _registered(client: Any, extension: str) -> bool:
    """Whether the phone reports ``extension`` registered, given time to re-register
    after a write when recording (a replay sees the same answers in the same order)."""
    for _ in range(20):
        accounts = await client.get_accounts()
        if any(a.get("sip_id") == extension and a.get("reg") == 1 for a in accounts):
            return True
        if recording_enabled():
            await asyncio.sleep(3)
    return False


async def sip_account(adapter: GrandstreamAdapter) -> None:
    client = await _client(adapter)
    keys = sip_account_p_values(SIP_ACCOUNT)
    names = ("enable", "server", "user_id", "auth_id", "display_name", "account_name")
    p = {name: keys[name].removeprefix("P") for name in names}
    before = await client.get_config(list(p.values()))
    assert before[p["user_id"]] == SIP_EXTENSION, "account 2 must hold the lab extension"
    assert before[p["enable"]] == "1" and await _registered(client, SIP_EXTENSION)
    secret = os.environ["FREESDN_RECORD_SIP_SECRET"] if recording_enabled() else "replay"
    label = before[p["display_name"]]
    for display in (label + " b", label):
        done = await adapter.configure_sip_account(
            MAC,
            before[p["server"]],
            SIP_EXTENSION,
            secret,
            display_name=display,
            account_index=SIP_ACCOUNT - 1,
            force=True,
        )
        assert done.success, done.error
        now = await client.get_config(list(p.values()))
        assert (now[p["display_name"]], now[p["account_name"]]) == (display, display), now
        assert (now[p["server"]], now[p["auth_id"]]) == (before[p["server"]], SIP_EXTENSION)
    # configure_sip_account names the account after its display name; this one had none.
    cleared = await adapter.set_phone_config(
        MAC, {keys["account_name"]: before[p["account_name"]]}, force=True
    )
    assert cleared.success, cleared.error
    assert await client.get_config(list(p.values())) == before
    assert await _registered(client, SIP_EXTENSION), "the line came back registered"


async def reads(adapter: GrandstreamAdapter) -> None:
    status = await adapter.get_device_status(MAC)
    assert "error" not in status, status
    info = status["info"]
    assert (info["model"], info["firmware_version"]) == ("GXP2170", "1.0.11.106"), info
    assert info["mac_address"] and info["uptime"] > 0, info
    assert status["network"]["phone_state"] == "available", status["network"]
    lines = {a["sip_user_id"]: a["registration_status"] for a in status["accounts"]}
    assert lines == {"7920": "registered", "7921": "registered"}, lines

    device = await adapter.get_device_info(MAC)
    assert device is not None
    assert (device.model, device.device_type, device.status) == ("GXP2170", "phone", "online")
    assert device.firmware_version == "1.0.11.106"

    config = await adapter.get_phone_config(MAC)
    assert config.success, config.error
    assert config.data["phone_model"] == "GXP2170", config.data

    client = await _client(adapter)
    registered = sorted(a["sip_id"] for a in await client.get_accounts() if a.get("reg") == 1)
    assert registered == ["7920", "7921"], registered
    line_status = await client.get_line_status()
    assert line_status.get("response") == "success", line_status
    assert {line["state"] for line in line_status["body"]} == {"idle"}, line_status


async def reboot(adapter: GrandstreamAdapter) -> None:
    done = await adapter.reboot_phone(MAC, force=True)
    assert done.success, done.error


SCENARIOS: list[tuple[str, Scenario]] = [
    ("line_key", line_key),
    ("display_label", display_label),
    ("provision_brightness", provision_brightness),
    ("sip_account", sip_account),
    ("reads", reads),
    ("reboot", reboot),  # last: the phone is away for two minutes after it
]


def _adapter() -> GrandstreamAdapter:
    recording = recording_enabled()
    port = os.environ.get("FREESDN_RECORD_PORT")
    adapter = GrandstreamAdapter(
        host="192.168.0.21",
        username=os.environ.get("FREESDN_RECORD_USERNAME", "admin") if recording else "admin",
        password="replay",
        phone_port=int(port) if port else None,
        phone_use_ssl=os.environ.get("FREESDN_RECORD_USE_SSL", "true") != "false",
    )
    adapter.add_phone(
        os.environ["FREESDN_RECORD_HOST"] if recording else "192.168.0.21",
        mac=MAC,
        password=os.environ.get("FREESDN_RECORD_PASSWORD", "replay") if recording else "replay",
        acknowledge_plaintext=os.environ.get("FREESDN_RECORD_USE_SSL") == "false",
    )
    return adapter


async def _run(name: str, scenario: Scenario) -> None:
    with use_cassette(f"grandstream/write_{name}", verify_ssl=False, ignore_body_keys=IGNORED):
        adapter = _adapter()
        try:
            with apply_window():
                await scenario(adapter)
        finally:
            await adapter.disconnect()


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_write_lifecycle_replays(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    await _run(name, scenario)


def test_a_password_row_of_the_phone_is_never_recorded() -> None:
    # config_get answers rows {alias, pvalue, value}; a password's row is named by its
    # alias, and a config write carries passwords under their P-number.
    got = sanitize_data(
        {
            "configs": [
                {"alias": "account.2.sip.subscriber.password", "pvalue": "406", "value": "s1"},
                {"alias": "account.2.name", "pvalue": "417", "value": "Line 2"},
            ],
            "pvalue": {"406": "s2", "P34": "s3", "1359": "s4", "270": "label"},
        }
    )
    text = json.dumps(got)
    for secret in ("s1", "s2", "s3", "s4"):
        assert f'"{secret}"' not in text, secret
    assert '"Line 2"' in text and '"label"' in text


# ---- the scenarios against a loopback stand-in for the phone (runs in CI) -----------


class _FakePhone:
    """Just enough of the GXP2170's web API for the scenarios above: the login, the
    config read and write, the key table, the status reads and the system operation."""

    def __init__(self) -> None:
        self.config = {"270": "", "334": "100", "8352": "5", "8": "0"}
        # the status bundle (config_get's named keys) and account 1, as on the lab phone
        self.config |= {"phone_model": "GXP2170", "68": "1.0.11.106", "35": "7920"}
        self.config |= {"AccountRegistered1": "1", "AccountRegisteredServer1": "10.250.0.16"}
        self.config |= {"AccountRegistered2": "1", "AccountRegisteredServer2": "10.250.0.16"}
        # account 2, as on the lab phone; its secret is the one the scenario sends
        self.config |= {"401": "1", "402": "10.250.0.16", "404": "7921", "405": "7921"}
        self.config |= {"406": "lab-sip-secret", "407": "fsdn line 7921", "417": ""}
        self.keys = [
            {
                "VKID": n,
                "TypeMode": 0 if n <= 6 else -1,
                "Account": n - 1 if n <= 6 else 0,
                "Description": "",
                "ValueName": "",
                "Priority": n - 1,
                "Locked": 0,
            }
            for n in range(1, 49)
        ]
        self.at_rest = (dict(self.config), json.dumps(self.keys))
        self.operations: list[str] = []

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/cgi-bin/access", self.access)
        app.router.add_post("/cgi-bin/dologin", self.dologin)
        app.router.add_post("/cgi-bin/dologout", self.ok)
        app.router.add_post("/cgi-bin/dorefresh", self.ok)
        app.router.add_get("/cgi-bin/config_get", self.config_get)
        app.router.add_put("/cgi-bin/config_update", self.config_update)
        app.router.add_get("/cgi-bin/api-mpk_download", self.mpk_download)
        app.router.add_post("/cgi-bin/api-save_mpk", self.save_mpk)
        app.router.add_post("/cgi-bin/api-sys_operation", self.sys_operation)
        app.router.add_get("/cgi-bin/api-get_accounts", self.get_accounts)
        app.router.add_post("/cgi-bin/api-get_phone_status", self.phone_status)
        app.router.add_get("/cgi-bin/api-get_time", self.time)
        app.router.add_get("/cgi-bin/api-get_system_status", self.system_status)
        app.router.add_get("/cgi-bin/api-get_line_status", self.line_status)
        return app

    @staticmethod
    async def phone_status(request: web.Request) -> web.Response:
        return web.json_response({"response": "success", "body": "available"})

    @staticmethod
    async def time(request: web.Request) -> web.Response:
        return web.json_response({"response": "success", "uptime": " 8:54"})

    @staticmethod
    async def system_status(request: web.Request) -> web.Response:
        return web.json_response({"response": "success", "results": []})

    @staticmethod
    async def line_status(request: web.Request) -> web.Response:
        body = [{"line": n, "state": "idle", "acct": 0, "active": 0} for n in range(1, 7)]
        return web.json_response({"response": "success", "body": body})

    @staticmethod
    async def ok(request: web.Request) -> web.Response:
        return web.json_response({"response": "success", "body": ""})

    @staticmethod
    async def access(request: web.Request) -> web.Response:
        return web.json_response({"response": "success", "body": "tok-123"})

    @staticmethod
    async def dologin(request: web.Request) -> web.Response:
        form = await request.post()
        assert form["password"] and form["password"] != "lab-secret", "the login is hashed"
        body = {"sid": "sid-1", "role": "admin", "ver": "0.0.0.0", "mac": "000b82000001"}
        return web.json_response({"response": "success", "body": body})

    async def config_get(self, request: web.Request) -> web.Response:
        assert request.query.get("sid") == "sid-1"
        rows = [
            {"alias": f"p{p}", "pvalue": p, "value": self.config.get(p, "")}
            for p in request.query["pvalues"].split(",")
        ]
        return web.json_response({"response": "success", "configs": rows})

    async def config_update(self, request: web.Request) -> web.Response:
        assert request.query.get("sid") == "sid-1"
        body = await request.json()
        assert not body["alias"]
        self.config.update({str(k): str(v) for k, v in body["pvalue"].items()})
        return web.json_response({"response": "success", "body": ""})

    async def mpk_download(self, request: web.Request) -> web.Response:
        assert (request.query.get("type"), request.query.get("page")) == ("1", "0")
        return web.json_response({"response": "success", "results": self.keys})

    async def save_mpk(self, request: web.Request) -> web.Response:
        rows = await request.json()
        assert [row["VKID"] for row in rows] == list(range(1, 49)), "the whole table"
        self.keys = rows
        return web.json_response({"response": "success"})

    async def get_accounts(self, request: web.Request) -> web.Response:
        rows = [
            {"id": 1, "sip_id": self.config["35"], "reg": 1},
            {"id": 2, "sip_id": self.config["404"], "reg": int(self.config["401"])},
        ]
        return web.json_response({"response": "success", "body": rows})

    async def sys_operation(self, request: web.Request) -> web.Response:
        form = await request.post()
        assert form["sid"] == "sid-1"
        self.operations.append(str(form["request"]))
        return web.json_response({"response": "success", "body": ""})


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_scenarios_record_and_replay_against_a_fake_phone(
    name: str, scenario: Scenario, tmp_path, monkeypatch, loopback_devices_allowed
) -> None:
    import tests.fixtures_harness as harness

    phone = _FakePhone()
    server = TestServer(phone.app(), host="127.0.0.1")
    await server.start_server()
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_HOST", "127.0.0.1")
    monkeypatch.setenv("FREESDN_RECORD_PORT", str(server.port))
    monkeypatch.setenv("FREESDN_RECORD_USE_SSL", "false")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "lab-user")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "lab-secret")
    monkeypatch.setenv("FREESDN_RECORD_SIP_SECRET", "lab-sip-secret")
    # The phone is on loopback here: allow it at setup (loopback_devices_allowed covers
    # connect time).
    monkeypatch.setattr("app.adapters.base.validate_host", lambda host, **_kw: host)
    monkeypatch.setattr(GrandstreamAdapter, "_validate_phone_ip", lambda *_: None)

    # Without the explicit write target, recording refuses (skips) before any call.
    monkeypatch.delenv("FREESDN_RECORD_WRITES", raising=False)
    with pytest.raises(pytest.skip.Exception, match="never production"):
        require_lab_write_target()
    monkeypatch.setenv("FREESDN_RECORD_WRITES", "127.0.0.1")
    try:
        await _run(name, scenario)
    finally:
        await server.close()
    # the lifecycle put everything back
    assert (phone.config, json.dumps(phone.keys)) == phone.at_rest
    assert phone.operations == (["REBOOT"] if name == "reboot" else [])
    raw = (tmp_path / "grandstream" / f"write_{name}.json").read_text(encoding="utf-8")
    for secret in ("lab-secret", "lab-user", "lab-sip-secret"):
        assert secret not in raw, secret

    # ... and the recording replays without the phone.
    for env in ("FREESDN_RECORD_FIXTURES", "FREESDN_RECORD_WRITES"):
        monkeypatch.delenv(env)
    for env in harness._LOGIN_ENVS:
        monkeypatch.delenv(env, raising=False)
    await _run(name, scenario)
