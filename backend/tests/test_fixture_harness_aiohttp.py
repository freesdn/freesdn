# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The cassette harness records and replays aiohttp clients too (FreePBX, Grandstream).

Recording runs against a real aiohttp server on loopback (standing in for the device);
replay runs with it gone. The payloads are shaped like FreePBX's OAuth2 token, GraphQL
and admin-page calls.
"""

from __future__ import annotations

import json

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

import tests.fixtures_harness as harness


def _device() -> web.Application:
    async def token(request: web.Request) -> web.Response:
        form = await request.post()
        assert form["client_secret"] == "lab-secret"
        return web.json_response({"access_token": "tok-123", "expires_in": 3600})

    async def gql(request: web.Request) -> web.Response:
        body = await request.json()
        return web.json_response({"data": {"deleteRingGroup": {"status": True},
                                           "sent": body["variables"]}})

    async def page(request: web.Request) -> web.Response:
        return web.Response(text="<html>login</html>", content_type="text/html")

    async def missing(request: web.Request) -> web.Response:
        return web.Response(status=404, text="nope")

    app = web.Application()
    app.router.add_post("/admin/api/api/token", token)
    app.router.add_post("/admin/api/api/gql", gql)
    app.router.add_get("/admin/config.php", page)
    app.router.add_get("/missing", missing)
    return app


async def _calls(base: str, number: object) -> tuple:
    async with aiohttp.ClientSession() as session:
        async with session.post(
            f"{base}/admin/api/api/token",
            data={"grant_type": "client_credentials", "client_id": "lab-client",
                  "client_secret": "lab-secret"},
        ) as resp:
            token = await resp.json()
        async with session.post(
            f"{base}/admin/api/api/gql",
            json={"query": "mutation($input: DeleteRingGroupInput!){ x }",
                  "variables": {"input": {"groupNumber": number}}},
            headers={"Authorization": f"Bearer {token['access_token']}"},
        ) as resp:
            data = await resp.json()
        async with session.get(f"{base}/admin/config.php") as resp:
            page = (resp.status, resp.content_type, await resp.text())
            with pytest.raises(aiohttp.ContentTypeError):
                await resp.json()
        async with session.get(f"{base}/missing") as resp:
            with pytest.raises(aiohttp.ClientResponseError) as err:
                resp.raise_for_status()
            missing = (resp.status, err.value.status)
    return token, data, page, missing


@pytest.fixture
async def recorded(tmp_path, monkeypatch):
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    for name in harness._LOGIN_ENVS:  # a recording shell's login is not this test's
        monkeypatch.delenv(name, raising=False)
    server = TestServer(_device(), host="127.0.0.1")
    await server.start_server()
    try:
        with harness.use_cassette("lab/aiohttp_pbx"):
            live = await _calls(str(server.make_url("")).rstrip("/"), 7951)
    finally:
        await server.close()
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    raw = (tmp_path / "lab" / "aiohttp_pbx.json").read_text(encoding="utf-8")
    return live, raw


async def test_recording_an_aiohttp_client_keeps_it_live_and_stores_it_sanitized(recorded):
    live, raw = recorded
    token, data, page, missing = live
    assert token["access_token"] == "tok-123"  # the code saw the device's real reply
    assert data["data"]["sent"] == {"input": {"groupNumber": 7951}}
    assert page == (200, "text/html", "<html>login</html>")
    assert missing == (404, 404)
    for secret in ("lab-secret", "tok-123"):
        assert secret not in raw, secret
    saved = json.loads(raw)
    assert saved["meta"]["format"] == 2
    token_call, gql_call, page_call, _ = saved["interactions"]
    assert token_call["request"]["body"]["form"].count("client_secret=REDACTED") == 1
    assert token_call["response"]["body"] == {
        "json": {"access_token": "REDACTED", "expires_in": 3600}
    }
    assert gql_call["request"]["body"]["json"]["variables"] == {"input": {"groupNumber": 7951}}
    assert "body" not in page_call["request"]


async def test_an_aiohttp_client_replays_without_the_device(recorded):
    with harness.use_cassette("lab/aiohttp_pbx"):
        token, data, page, missing = await _calls("https://device.invalid", 7951)
    assert token == {"access_token": "REDACTED", "expires_in": 3600}
    assert data["data"]["deleteRingGroup"] == {"status": True}
    assert page == (200, "text/html", "<html>login</html>")
    assert missing == (404, 404)


async def test_an_aiohttp_replay_fails_when_the_write_changed(recorded):
    # The FreePBX ring-group delete sent "7951" where the PBX takes an Int: a replay
    # catches such a change, because the device only ever accepted the recorded body.
    with harness.use_cassette("lab/aiohttp_pbx"), pytest.raises(AssertionError) as err:
        await _calls("https://device.invalid", "7951")
    assert "request body differs" in str(err.value)


async def test_aiohttp_is_restored_after_the_cassette(recorded):
    before = aiohttp.ClientSession._request
    with harness.use_cassette("lab/aiohttp_pbx"):
        assert aiohttp.ClientSession._request is not before
    assert aiohttp.ClientSession._request is before
