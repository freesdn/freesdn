# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Self-tests + worked example for the recorded-fixture (cassette) harness.

These run in CI in REPLAY mode (no hardware). They demonstrate the pattern every
adapter cassette test follows: wrap the adapter call in ``use_cassette(...)``, and
assert that the adapter parses/normalizes the REAL captured payload correctly.

To capture a real cassette from your lab, see tests/fixtures_harness/README.md.
"""

from __future__ import annotations

import json

import httpx
import pytest

from tests.fixtures_harness import use_cassette


async def test_replay_serves_the_recorded_real_payload() -> None:
    """REPLAY: the cassette serves the exact payload captured from a real Omada controller.

    This is the template: in a real adapter test you'd build the adapter's client here
    instead of a bare httpx.AsyncClient, call e.g. ``await client.list_sites()``, and
    assert the NORMALIZED result. The point is that the bytes under test came from real
    hardware, so a vendor field rename breaks this test instead of passing silently.
    """
    with use_cassette("omada/sites_list"):
        async with httpx.AsyncClient(base_url="https://omada.lab.example") as client:
            resp = await client.get(
                "/api/v2/sites", params={"currentPage": 1, "currentPageSize": 100}
            )

    assert resp.status_code == 200
    payload = resp.json()
    assert payload["errorCode"] == 0
    sites = payload["result"]["data"]
    assert len(sites) == 1
    assert sites[0]["name"] == "HQ"
    assert sites[0]["id"] == "5f3e9a7c2b1d4e0099aa1234"


async def test_uncovered_call_fails_loudly() -> None:
    """A call the cassette does not cover must raise, not silently pass.

    This is the mechanism that catches "the adapter started making a new request"
    (e.g. after a refactor or a vendor API change) without a fresh recording.
    """
    with use_cassette("omada/sites_list"):
        async with httpx.AsyncClient(base_url="https://omada.lab.example") as client:
            with pytest.raises(AssertionError, match="no recorded interaction"):
                await client.get("/api/v2/this-endpoint-was-never-recorded")


async def test_missing_cassette_load_raises_with_record_instructions() -> None:
    """The low-level loader raises with the record workflow. ``use_cassette``
    translates this into a pytest SKIP on replay (see the harness), so adapter
    cassette tests skip cleanly in public CI / on machines with no lab recording
    instead of failing."""
    from tests.fixtures_harness import Cassette

    with pytest.raises(FileNotFoundError, match="Record it against real hardware"):
        Cassette("omada/does_not_exist_yet").load()


def test_missing_cassette_skips_on_replay() -> None:
    """End-to-end: replaying an absent cassette SKIPS (never fails) — the behavior
    public CI relies on when the off-repo recordings folder isn't present."""
    import pytest as _pytest

    with _pytest.raises(_pytest.skip.Exception):
        with use_cassette("omada/does_not_exist_yet"):
            pass


# ---- write cassettes: sanitized recordings, request bodies checked on replay ----

_PEM_KEY = (
    # A fake (24 bytes), split so the release's private-key scan does not read it,
    # with the certificate's end below, as a key.
    "-----BEGIN PRIVATE " + "KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
)
_PEM_CERT = (
    "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkq\n-----END CERTIFICATE-----"
)
_OPENVPN_KEY = (
    "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n"
    "4f1c9a7e0b2d6c8a5e3f1b9d7c5a3e1f\n-----END OpenVPN Static key V1-----\n"
)


def test_a_private_key_in_a_form_field_is_never_stored() -> None:
    # Proxmox's certificate upload posts the key as a form field named "key", which no
    # secret-name rule covers; the PEM block rule now applies to form and query values
    # as it does to JSON strings and text.
    import urllib.parse

    from tests.fixtures_harness import REDACTED, sanitize_body, sanitize_query

    form = urllib.parse.urlencode(
        {"certificates": _PEM_CERT, "key": _PEM_KEY, "restart": "1", "password": "pw"}
    )
    stored = sanitize_body(form.encode(), "application/x-www-form-urlencoded")
    fields = dict(urllib.parse.parse_qsl(stored["form"], keep_blank_values=True))
    assert fields == {
        "certificates": _PEM_CERT,
        "key": f"-----BEGIN PRIVATE KEY-----{REDACTED}",
        "restart": "1",
        "password": REDACTED,
    }
    assert "MIIEvQIBADAN" not in stored["form"]
    query = sanitize_query(urllib.parse.urlencode({"key": _PEM_KEY, "vmid": "201"}))
    assert "MIIEvQIBADAN" not in query
    assert dict(urllib.parse.parse_qsl(query))["vmid"] == "201"


def test_a_login_on_a_recorded_web_page_is_never_stored() -> None:
    # E1506: FreePBX's trunk page has the login at the provider in its form fields.
    from tests.fixtures_harness import REDACTED, sanitize_body

    page = (
        '<input type="text" name="trunk_name" value="carrier">'
        '<input type="text" name="register" value="4930:pr0vider@sip.example.com/4930>1">'
        "<input name='secret' id='secret' value='pr0vider'><input name='secret' value=''>"
        '<input type="hidden" name="__csrf_token" value="abc123">'
    )
    assert sanitize_body(page.encode(), "text/html") == {
        "text": page.replace("4930:pr0vider@sip.example.com/4930>1", REDACTED).replace(
            "'pr0vider'", f'"{REDACTED}"'
        )
    }
    stored = sanitize_body(b'{"register": "4930:pr0vider@sip.example.com"}')
    assert stored == {"json": {"register": REDACTED}}


def test_sanitizer_redacts_secret_fields_and_keeps_structure() -> None:
    from tests.fixtures_harness import REDACTED, sanitize_data

    data = {
        "user": {
            "name": "root",
            "password": "lab-pass",
            "apikeys": [{"key": "K1", "secret": "S1"}],
        },
        "psk": "wifi-key",
        "wpa_psk_enabled": True,
        "token_ttl": 3600,
        "community": "public",
        "key": "lan",
        "rules": [{"pre-shared-key": "ipsec-psk", "descr": "keep me"}],
        "empty_password": "",
        "authServer": [{"radiusServerIp": "10.0.0.1", "radiusPwd": "rad-secret"}],
        "acctServer": [{"accountingServerPwd": "acct-secret"}],
        "coaPwd": "coa-secret",
    }
    out = sanitize_data(data)
    assert out["user"] == {
        "name": "root",
        "password": REDACTED,
        "apikeys": [{"key": REDACTED, "secret": REDACTED}],
    }
    assert out["psk"] == REDACTED
    assert out["community"] == REDACTED
    assert out["rules"] == [{"pre-shared-key": REDACTED, "descr": "keep me"}]
    # Flags and counts under secret-like names keep their type (the adapter parses them).
    assert out["wpa_psk_enabled"] is True
    assert out["token_ttl"] == 3600
    # "key" alone is a common field name, not key material; empty values stay empty.
    assert out["key"] == "lan"
    assert out["empty_password"] == ""
    # Omada 6.3 names its RADIUS secrets ...Pwd and reads them back in clear.
    assert out["authServer"] == [{"radiusServerIp": "10.0.0.1", "radiusPwd": REDACTED}]
    assert out["acctServer"] == [{"accountingServerPwd": REDACTED}]
    assert out["coaPwd"] == REDACTED


def test_sanitizer_redacts_private_keys_hashes_and_xml_secrets() -> None:
    from tests.fixtures_harness import REDACTED, sanitize_text

    text = (
        "<opnsense><system><user><name>root</name>"
        "<password>$2y$11$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQ</password>"
        "</user></system><cert><descr>web</descr><crt>Q0VSVA==</crt><prv>LS0tLS1CRUdJTg==</prv>"
        "</cert><wireless><psk>wifi-key</psk></wireless><empty><password></password></empty>"
        f"</opnsense>\n{_PEM_KEY}\n{_PEM_CERT}\nshadow: $6$rounds=5000$saltsalt$hashhashhashhash"
    )
    out = sanitize_text(text)
    for secret in ("$2y$11$", "LS0tLS1CRUdJTg==", "wifi-key", "MIIEvQIBADAN", "$6$rounds"):
        assert secret not in out
    assert f"<prv>{REDACTED}</prv>" in out
    assert f"<psk>{REDACTED}</psk>" in out
    assert "<password></password>" in out
    # Public material and ordinary fields are kept.
    assert "<descr>web</descr>" in out
    assert "<crt>Q0VSVA==</crt>" in out
    assert _PEM_CERT in out
    assert "-----BEGIN PRIVATE KEY-----REDACTED" in out


def test_sanitizer_redacts_ipsec_session_keys() -> None:
    # OPNsense's SAD read sends an installed SA's keys as hex words.
    from tests.fixtures_harness import REDACTED, sanitize_data

    out = sanitize_data({"spi": "cc72651c", "m_enc": ["a1b2c3d4"], "m_auth": ["e5f6a7b8"]})
    assert out == {"spi": "cc72651c", "m_enc": [REDACTED], "m_auth": [REDACTED]}


def test_sanitizer_redacts_an_openvpn_static_key_under_any_field_name() -> None:
    # pfSense's REST API sends an OpenVPN server's tls-auth key as "tls".
    from tests.fixtures_harness import REDACTED, sanitize_data

    out = sanitize_data({"tls": _OPENVPN_KEY, "tls_type": "auth", "descr": "lab"})
    assert "4f1c9a7e0b2d" not in str(out)
    assert out["tls"].count(f"-----BEGIN OpenVPN Static key V1-----{REDACTED}") == 1
    assert (out["tls_type"], out["descr"]) == ("auth", "lab")


_RULE = {"enabled": "1", "action": "pass", "interface": "lan", "description": "run 1"}


def _fake_device(request: httpx.Request) -> httpx.Response:
    """A device that answers a login, a rule write, a config read and an apply."""
    if request.url.path == "/api/login":
        return httpx.Response(200, json={"token": "tok-123", "token_ttl": 3600})
    if request.url.path == "/api/rules":
        return httpx.Response(200, json={"result": "saved", "uuid": "u-1"})
    if request.url.path == "/api/config":
        return httpx.Response(
            200,
            text="<opnsense><user><password>$2y$11$abcdefghijklmnopqrstuv</password></user></opnsense>",
            headers={"content-type": "application/xml"},
        )
    if request.url.path == "/api/apply":
        return httpx.Response(200, json={"status": "ok"})
    return httpx.Response(404)


async def _session(
    rule: dict[str, str], *, user: str, password: str, apply_body: dict | None = None
) -> httpx.Response:
    async with httpx.AsyncClient(base_url="https://device.invalid") as client:
        login = await client.post("/api/login", json={"username": user, "password": password})
        assert login.status_code == 200
        await client.post("/api/rules", json={"rule": rule})
        config = await client.get("/api/config", params={"apikey": "k-1", "format": "xml"})
        if apply_body is None:
            await client.post("/api/apply")
        else:
            await client.post("/api/apply", json=apply_body)
        return config


@pytest.fixture
def lab_recording(tmp_path, monkeypatch):
    """Record one session against the fake device into an off-repo folder."""
    import tests.fixtures_harness as harness

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    for name in harness._LOGIN_ENVS:  # a recording shell's login is not this test's
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(_fake_device))

    async def _record() -> tuple[httpx.Response, dict]:
        with harness.use_cassette("lab/rule_write"):
            config = await _session(_RULE, user="labuser", password="lab-pass")
        monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
        path = tmp_path / "lab" / "rule_write.json"
        raw = path.read_text(encoding="utf-8")
        for secret in ("lab-pass", "tok-123", "$2y$11$", "k-1"):
            assert secret not in raw, secret
        return config, json.loads(raw)

    return _record


async def test_recording_keeps_real_replies_live_and_stores_them_sanitized(lab_recording) -> None:
    config, saved = await lab_recording()
    # The code under test saw the device's real reply while recording ...
    assert "$2y$11$" in config.text
    # ... and the stored copy is sanitized and versioned.
    assert saved["meta"]["format"] == 2
    assert saved["meta"]["sanitized"] is True
    login, rule, cfg, apply = saved["interactions"]
    assert login["request"]["body"] == {"json": {"username": "labuser", "password": "REDACTED"}}
    assert login["response"]["body"] == {"json": {"token": "REDACTED", "token_ttl": 3600}}
    assert rule["request"]["body"] == {"json": {"rule": _RULE}}
    assert cfg["request"]["query"] == "apikey=REDACTED&format=xml"
    assert "body" not in cfg["request"]
    assert "REDACTED" in cfg["response"]["body"]["text"]
    # An empty POST is stored too, so a body appearing later fails the replay.
    assert apply["request"]["body"] == {"text": ""}


async def test_replay_accepts_the_recorded_write(lab_recording) -> None:
    from tests.fixtures_harness import use_cassette

    await lab_recording()
    # A replay logs in with dummy parameters; the username is never compared and the
    # password is redacted on both sides.
    with use_cassette("lab/rule_write"):
        config = await _session(_RULE, user="replay", password="replay")
    assert config.status_code == 200


async def test_replay_fails_when_the_write_body_changed(lab_recording) -> None:
    from tests.fixtures_harness import use_cassette

    await lab_recording()
    changed = {**_RULE, "enabled": "0"}
    with use_cassette("lab/rule_write"):
        with pytest.raises(AssertionError, match=r"request body differs.*\$\.rule\.enabled"):
            await _session(changed, user="replay", password="replay")


async def test_replay_skips_listed_volatile_fields(lab_recording) -> None:
    from tests.fixtures_harness import use_cassette

    await lab_recording()
    rerun = {**_RULE, "description": "run 2"}
    with use_cassette("lab/rule_write", ignore_body_keys={"description"}):
        await _session(rerun, user="replay", password="replay")
    with use_cassette("lab/rule_write"):
        with pytest.raises(AssertionError, match=r"\$\.rule\.description"):
            await _session(rerun, user="replay", password="replay")


async def test_replay_fails_when_an_empty_post_gains_a_body(lab_recording) -> None:
    from tests.fixtures_harness import use_cassette

    await lab_recording()
    with use_cassette("lab/rule_write"):
        with pytest.raises(AssertionError, match="text body recorded, json body sent"):
            await _session(_RULE, user="replay", password="replay", apply_body={"all": True})


async def test_replay_serves_concurrent_requests_in_another_order(tmp_path, monkeypatch) -> None:
    """The adapters read with asyncio.gather, so requests may arrive in another order
    than they were recorded; repeated calls to one path pick the recording whose body
    matches."""
    import tests.fixtures_harness as harness

    def device(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"path": request.url.path, "sent": request.content.decode()}
        )

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(device))

    async def calls(order: list[str]) -> dict[str, object]:
        replies: dict[str, object] = {}
        async with httpx.AsyncClient(base_url="https://device.invalid") as client:
            for kind in order:
                if kind in ("a", "b"):
                    resp = await client.get(f"/api/{kind}")
                else:
                    resp = await client.post("/api/item", json={"n": kind})
                replies[kind] = resp.json()
        return replies

    with harness.use_cassette("lab/order"):
        recorded = await calls(["a", "b", "1", "2"])
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    with harness.use_cassette("lab/order"):
        replayed = await calls(["b", "a", "2", "1"])
    assert replayed == recorded


async def test_replay_fails_when_a_write_targets_another_object(tmp_path, monkeypatch) -> None:
    """pfSense deletes by ``?id=N``: a write's query is its target and is compared."""
    import tests.fixtures_harness as harness

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setattr(
        httpx,
        "AsyncHTTPTransport",
        lambda **_: httpx.MockTransport(lambda _request: httpx.Response(200, json={"ok": True})),
    )

    async def delete(object_id: str) -> None:
        async with httpx.AsyncClient(base_url="https://device.invalid") as client:
            await client.get("/api/v2/firewall/rules", params={"limit": "0"})
            await client.delete("/api/v2/firewall/rule", params={"id": object_id})

    with harness.use_cassette("lab/delete"):
        await delete("3")
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    with harness.use_cassette("lab/delete"):
        await delete("3")
    with harness.use_cassette("lab/delete"):
        with pytest.raises(AssertionError, match="query differs"):
            await delete("4")


async def test_recording_a_gzipped_reply(tmp_path, monkeypatch) -> None:
    """pfSense's nginx gzips its JSON: the client and the cassette both get plain JSON.

    The record transport handed the decoded body on with ``Content-Encoding: gzip``
    still set, so the client decoded it again and every request failed with a zlib
    error (found recording the 27.01 lab pfSense).
    """
    import gzip

    import tests.fixtures_harness as harness

    payload = {"code": 200, "data": [{"name": "unbound", "status": True}]}

    def gzipping_device(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
            content=gzip.compress(json.dumps(payload).encode()),
        )

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(gzipping_device)
    )
    with harness.use_cassette("lab/gzipped"):
        async with httpx.AsyncClient(base_url="https://device.invalid") as client:
            live = await client.get("/api/v2/status/services")
    assert live.json() == payload
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    saved = json.loads((tmp_path / "lab" / "gzipped.json").read_text(encoding="utf-8"))
    assert saved["interactions"][0]["response"]["body"] == {"json": payload}
    with harness.use_cassette("lab/gzipped"):
        async with httpx.AsyncClient(base_url="https://device.invalid") as client:
            replayed = await client.get("/api/v2/status/services")
    assert replayed.json() == payload


async def test_a_digest_login_replays(tmp_path, monkeypatch) -> None:
    """A 401's digest challenge is kept, so a digest-auth device replays.

    The cassette kept only Content-Type, so the replayed 401 had no WWW-Authenticate
    and the client could not answer it: every Hikvision replay failed "Authentication
    failed" (found recording the office NVR for 27.01). The challenge holds no
    credential (realm, nonce, qop); other headers are still dropped.
    """
    import tests.fixtures_harness as harness

    challenge = 'Digest realm="nvr", qop="auth", nonce="6b4e3f", algorithm="MD5"'

    def digest_device(request: httpx.Request) -> httpx.Response:
        if not request.headers.get("authorization", "").startswith("Digest "):
            return httpx.Response(
                401,
                headers={"www-authenticate": challenge, "server": "App-webs/", "set-cookie": "x=1"},
                text="unauthorized",
            )
        return httpx.Response(200, headers={"content-type": "application/xml"}, text="<ok/>")

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(digest_device))
    auth = httpx.DigestAuth("viewer", "not-the-real-one")
    with harness.use_cassette("lab/digest"):
        async with httpx.AsyncClient(base_url="http://device.invalid", auth=auth) as client:
            assert (await client.get("/ISAPI/System/deviceInfo")).status_code == 200
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    saved = json.loads((tmp_path / "lab" / "digest.json").read_text(encoding="utf-8"))
    kept = saved["interactions"][0]["response"]["headers"]
    assert kept["www-authenticate"] == challenge
    assert set(kept) == {"www-authenticate", "content-type"}  # server, set-cookie dropped
    with harness.use_cassette("lab/digest"):
        async with httpx.AsyncClient(base_url="http://device.invalid", auth=auth) as client:
            replayed = await client.get("/ISAPI/System/deviceInfo")
    assert replayed.status_code == 200 and replayed.text == "<ok/>"


def test_a_password_in_a_url_is_redacted() -> None:
    from tests.fixtures_harness import REDACTED, sanitize_data, sanitize_text

    url = "rtsp://viewer:s3cret-9@192.0.2.20:554/Streaming/Channels/101"
    assert sanitize_text(url) == f"rtsp://viewer:{REDACTED}@192.0.2.20:554/Streaming/Channels/101"
    assert sanitize_data({"uri": url})["uri"].count("s3cret-9") == 0
    for kept in ("https://192.0.2.20:8443/ISAPI/System/deviceInfo", "rtsp://viewer@192.0.2.20/x"):
        assert sanitize_text(kept) == kept


_NVR_USER = "nvr-guest-7"
_NVR_PASSWORD = "Gu3st!pass#9"


def _nvr(request: httpx.Request) -> httpx.Response:
    """An NVR that names the account that logged in, as Hikvision ISAPI does."""
    path = request.url.path
    if path == "/ISAPI/ContentMgmt/logSearch":
        xml = (
            "<CMSearchResult><matchList><searchMatchItem><logDescriptor>"
            "<metaId>log.std-cgi.com/Information/Remote Login</metaId>"
            f"<userName>{_NVR_USER}</userName><ipAddress>192.0.2.5</ipAddress>"
            "</logDescriptor></searchMatchItem></matchList></CMSearchResult>"
        )
        return httpx.Response(200, text=xml, headers={"content-type": "application/xml"})
    if path == "/ISAPI/Security/onlineUser":
        return httpx.Response(200, json={"OnlineUserList": [{"userName": _NVR_USER}], _NVR_USER: 1})
    if path == "/ISAPI/Streaming/channels/101/picture":
        jpeg = bytes([0xFF, 0xD8, 0xFF, 0xE0]) + _NVR_USER.encode() + bytes([0xFF, 0xD9])
        return httpx.Response(200, content=jpeg, headers={"content-type": "image/jpeg"})
    if path == "/ISAPI/Streaming/channels/101/uri":
        uri = f"rtsp://{_NVR_USER}:{_NVR_PASSWORD}@192.0.2.10:554/Streaming/Channels/101"
        return httpx.Response(200, json={"uri": uri})
    return httpx.Response(404)


async def test_the_recordings_own_login_never_reaches_the_cassette(tmp_path, monkeypatch) -> None:
    """The office NVR's read-only login (27.01): an NVR names the account that logged in
    (log search, online users) under field names no secret rule knows, in a key, in a
    binary body, inside a stream URL and percent-encoded in a query. Every occurrence of the recording's login is
    scrubbed from the saved cassette; the code under test still saw the real replies."""
    import base64
    import urllib.parse

    import tests.fixtures_harness as harness

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", _NVR_USER)
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", _NVR_PASSWORD)
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(_nvr))
    with harness.use_cassette("lab/nvr_login"):
        async with httpx.AsyncClient(
            base_url="https://nvr.invalid", auth=httpx.BasicAuth(_NVR_USER, _NVR_PASSWORD)
        ) as client:
            logs = await client.post(
                "/ISAPI/ContentMgmt/logSearch", content=f"<CMSearchDescription>{_NVR_USER}"
            )
            online = await client.get(
                "/ISAPI/Security/onlineUser", params={"user": _NVR_USER, "probe": _NVR_PASSWORD}
            )
            picture = await client.get("/ISAPI/Streaming/channels/101/picture")
            uri = await client.get("/ISAPI/Streaming/channels/101/uri")
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")

    assert _NVR_USER in logs.text and online.json()["OnlineUserList"][0]["userName"] == _NVR_USER
    assert _NVR_USER.encode() in picture.content and _NVR_PASSWORD in uri.json()["uri"]

    raw = (tmp_path / "lab" / "nvr_login.json").read_text(encoding="utf-8")
    basic = base64.b64encode(f"{_NVR_USER}:{_NVR_PASSWORD}".encode()).decode()
    encoded = urllib.parse.quote(_NVR_PASSWORD, safe="")  # the query's form of it
    for leak in (_NVR_USER, _NVR_PASSWORD, encoded, basic, "Gu3st"):
        assert leak not in raw
    saved = json.loads(raw)
    assert saved["meta"]["login_scrubbed"] is True
    stored_jpeg = base64.b64decode(saved["interactions"][2]["response"]["body"]["b64"])
    assert _NVR_USER.encode() not in stored_jpeg and b"REDACTED" in stored_jpeg


async def test_a_registered_login_is_scrubbed_too(tmp_path, monkeypatch) -> None:
    """A login read from a controller row (the recorder's database path) is not in the
    environment: registered, it is scrubbed the same way."""
    import tests.fixtures_harness as harness

    monkeypatch.setattr(harness, "_registered_login_values", set())
    for name in harness._LOGIN_ENVS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(_nvr))
    harness.register_login_value(_NVR_USER)
    harness.register_login_value(None)  # nothing to register
    with harness.use_cassette("lab/nvr_registered"):
        async with httpx.AsyncClient(base_url="https://nvr.invalid") as client:
            await client.get("/ISAPI/Security/onlineUser")
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    raw = (tmp_path / "lab" / "nvr_registered.json").read_text(encoding="utf-8")
    assert _NVR_USER not in raw and "REDACTED" in raw


_UBUS_SID = "5f8c0a1e9d2b47c3a6e1f0b9c8d7e6a5"
_UBUS_PASSWORD = "ubus-lab-pass-3"


def _ubus(request: httpx.Request) -> httpx.Response:
    """An OpenWrt box: ``session.login`` hands out a session id that every later call
    carries as its first positional parameter; ``system info`` reports the rootfs
    under ``root``."""
    call = json.loads(request.content)
    sid, obj, method, _args = call["params"]
    if (obj, method) == ("session", "login"):
        assert sid == "0" * 32
        reply = [0, {"ubus_rpc_session": _UBUS_SID, "timeout": 300}]
    elif sid != _UBUS_SID:
        reply = [6]  # UBUS_STATUS_PERMISSION_DENIED
    else:
        reply = [0, {"root": {"total": 98304, "free": 90112}, "home": "/root"}]
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": call["id"], "result": reply})


async def _ubus_session(password: str) -> dict:
    async with httpx.AsyncClient(base_url="https://openwrt.invalid") as client:

        async def call(sid: str, obj: str, method: str, args: dict) -> list:
            body = {"jsonrpc": "2.0", "id": 1, "method": "call", "params": [sid, obj, method, args]}
            return (await client.post("/ubus", json=body)).json()["result"]

        login = await call("0" * 32, "session", "login", {"username": "root", "password": password})
        info = await call(login[1]["ubus_rpc_session"], "system", "info", {})
        assert info[0] == 0, info
        return info[1]


async def test_a_handed_out_session_id_is_scrubbed_and_replays(tmp_path, monkeypatch) -> None:
    """OpenWrt (27.01): the ubus session id is a bearer credential while it lives, and
    it travels in every request's positional ``params``, where no field name says so.
    It is saved as REDACTED in the login reply and in every request, and the replay
    sends back the REDACTED id it was handed, so it still matches."""
    import tests.fixtures_harness as harness

    monkeypatch.setattr(harness, "_registered_login_values", set())
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "root")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", _UBUS_PASSWORD)
    real = httpx.AsyncHTTPTransport
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(_ubus))
    with harness.use_cassette("lab/ubus_session"):
        recorded = await _ubus_session(_UBUS_PASSWORD)
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")

    raw = (tmp_path / "lab" / "ubus_session.json").read_text(encoding="utf-8")
    assert _UBUS_SID not in raw and _UBUS_PASSWORD not in raw
    saved = json.loads(raw)
    login, info = saved["interactions"]
    assert login["response"]["body"]["json"]["result"][1]["ubus_rpc_session"] == "REDACTED"
    assert info["request"]["body"]["json"]["params"][0] == "REDACTED"

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", real)
    with harness.use_cassette("lab/ubus_session"):
        assert await _ubus_session("replay") == recorded


async def test_a_default_account_name_is_not_scrubbed(tmp_path, monkeypatch) -> None:
    """``root`` logs in to OpenWrt's ubus. Scrubbed as text it would turn the rootfs
    usage key ``root`` and the path ``/root`` into REDACTED; the password still goes."""
    import tests.fixtures_harness as harness

    monkeypatch.setattr(harness, "_registered_login_values", set())
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "root")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", _UBUS_PASSWORD)
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(_ubus))
    with harness.use_cassette("lab/ubus_root"):
        await _ubus_session(_UBUS_PASSWORD)
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")

    saved = json.loads((tmp_path / "lab" / "ubus_root.json").read_text(encoding="utf-8"))
    info = saved["interactions"][1]["response"]["body"]["json"]["result"][1]
    assert info == {"root": {"total": 98304, "free": 90112}, "home": "/root"}
    logins = harness._login_values()
    assert _UBUS_PASSWORD in logins and "root" not in logins
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "admin")
    assert "admin" not in harness._login_values()
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "freesdn")
    assert "freesdn" in harness._login_values()


# ── multipart uploads (TrueNAS /_upload) ─────────────────────────────


async def _upload(content: bytes) -> httpx.Response:
    async with httpx.AsyncClient(base_url="https://nas.lab.example") as client:
        return await client.post(
            "/_upload",
            data={"data": json.dumps({"method": "filesystem.put", "params": ["/mnt/t/f", {}]})},
            files={"file": ("blob", content, "application/octet-stream")},
        )


async def test_a_multipart_upload_replays_though_its_boundary_is_new(tmp_path, monkeypatch) -> None:
    """httpx picks a random boundary per request, so a byte-for-byte comparison could
    never replay an upload; the parts are compared instead, and a changed file part
    still fails."""
    import tests.fixtures_harness as harness

    def _device(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"job_id": 7})

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(_device))
    payload = bytes(range(256))
    with harness.use_cassette("lab/upload"):
        await _upload(payload)
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")

    saved = json.loads((tmp_path / "lab" / "upload.json").read_text(encoding="utf-8"))
    parts = saved["interactions"][0]["request"]["body"]["multipart"]
    assert [(p["name"], p["filename"]) for p in parts] == [("data", None), ("file", "blob")]
    assert parts[0]["body"]["json"]["method"] == "filesystem.put"

    with harness.use_cassette("lab/upload"):
        resp = await _upload(payload)
    assert resp.json() == {"job_id": 7}
    with harness.use_cassette("lab/upload"), pytest.raises(AssertionError, match="body differs"):
        await _upload(payload[:-1] + b"x")


def test_a_one_shot_download_token_is_scrubbed_from_a_websocket_reply() -> None:
    from tests.fixtures_harness.ws_cassette import _stored

    assert _stored([12, "/_download/12?auth_token=abc123&x=1"]) == [
        12,
        "/_download/12?auth_token=REDACTED&x=1",
    ]
    assert _stored("/mnt/t/a?b") == "/mnt/t/a?b"


def _recording_device(tmp_path, monkeypatch, status: int) -> None:
    import tests.fixtures_harness as harness

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    for name in harness._LOGIN_ENVS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        httpx,
        "AsyncHTTPTransport",
        lambda **_: httpx.MockTransport(lambda _request: httpx.Response(status, json={})),
    )


async def _record_two_reads(name: str) -> None:
    from tests.fixtures_harness import use_cassette

    with use_cassette(name):
        async with httpx.AsyncClient(base_url="https://device.invalid") as client:
            await client.get("/api/status")
            await client.get("/api/rules")


async def test_a_recording_with_no_real_answer_keeps_the_cassette(tmp_path, monkeypatch) -> None:
    """2026-12-09: recordings pointed at the wrong device replaced 194 cassettes with
    its 404s. Now such a recording fails and the cassette on disk stays."""
    from tests.fixtures_harness import CassetteNotReplaced

    _recording_device(tmp_path, monkeypatch, 200)
    await _record_two_reads("lab/guarded")
    path = tmp_path / "lab" / "guarded.json"
    good = path.read_text(encoding="utf-8")

    _recording_device(tmp_path, monkeypatch, 404)
    with pytest.raises(CassetteNotReplaced, match="2 requests"):
        await _record_two_reads("lab/guarded")
    assert path.read_text(encoding="utf-8") == good


async def test_a_first_recording_of_a_refusal_is_saved(tmp_path, monkeypatch) -> None:
    _recording_device(tmp_path, monkeypatch, 404)
    await _record_two_reads("lab/refusal")
    saved = json.loads((tmp_path / "lab" / "refusal.json").read_text(encoding="utf-8"))
    assert [it["response"]["status"] for it in saved["interactions"]] == [404, 404]
    # ... and a later one with refusals only replaces it (nothing real to lose).
    await _record_two_reads("lab/refusal")


async def test_a_recording_with_real_answers_replaces_the_cassette(tmp_path, monkeypatch) -> None:
    _recording_device(tmp_path, monkeypatch, 404)
    await _record_two_reads("lab/fixed")
    _recording_device(tmp_path, monkeypatch, 200)
    await _record_two_reads("lab/fixed")
    saved = json.loads((tmp_path / "lab" / "fixed.json").read_text(encoding="utf-8"))
    assert [it["response"]["status"] for it in saved["interactions"]] == [200, 200]


def test_a_websocket_recording_with_no_result_keeps_the_cassette(tmp_path, monkeypatch) -> None:
    """The JSON-RPC (TrueNAS) recorder keeps the same rule as the HTTP one."""
    from tests.fixtures_harness import CassetteNotReplaced
    from tests.fixtures_harness.ws_cassette import WsCassette

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    first = WsCassette("lab/ws")
    first.record("system.info", [], {"error": {"message": "not yet"}})
    first.save()  # a first recording of a refusal is saved
    good = WsCassette("lab/ws")
    good.record("system.info", [], {"result": {"version": "25.10.8"}})
    good.save()  # one with a result replaces it
    path = tmp_path / "lab" / "ws.json"
    saved = path.read_text(encoding="utf-8")

    for exchanges in ([], [("pool.query", {"error": {"message": "refused"}})]):
        bad = WsCassette("lab/ws")
        for method, reply in exchanges:
            bad.record(method, [], reply)
        with pytest.raises(CassetteNotReplaced, match="lab/ws"):
            bad.save()
    assert path.read_text(encoding="utf-8") == saved


@pytest.mark.parametrize(
    ("content", "content_type"),
    [
        (b'{"name": "corp", "authServer": [{"radiusPwd": "hunter2-xyz"}]}', "application/json"),
        (b"name=corp&password=hunter2-xyz", "application/x-www-form-urlencoded"),
    ],
)
def test_a_secret_sent_is_not_kept_where_the_answer_quotes_it(
    content: bytes, content_type: str
) -> None:
    """A secret's name masks it in the request; a device's refusal can quote the value
    in its message, under a name that is no secret's."""
    from tests.fixtures_harness import Cassette

    cassette = Cassette("lab/quoted")
    request = httpx.Request(
        "POST",
        "https://device.test/api/profiles",
        content=content,
        headers={"content-type": content_type},
    )
    answer = {"errorCode": -1001, "msg": "Shared secret hunter2-xyz is too weak.", "n": 7}

    cassette.record(
        request,
        400,
        {"content-type": "application/json"},
        json.dumps(answer).encode(),
        reason="Bad secret hunter2-xyz",
    )

    stored = json.dumps(cassette.interactions)
    assert "hunter2-xyz" not in stored
    response = cassette.interactions[0]["response"]
    assert response["body"]["json"]["msg"] == "Shared secret REDACTED is too weak."
    assert response["body"]["json"]["n"] == 7
    assert response["reason"] == "Bad secret REDACTED"


@pytest.mark.parametrize(
    ("answer_type", "answer", "where"),
    [
        (
            "application/json",
            b'{"rejected": {"hunter2 xyz/&": "too weak"}, "n": 7}',
            "a key",
        ),
        ("text/plain", b"bad value hunter2%20xyz%2F%26 refused", "percent-encoded text"),
        ("text/plain", b"bad value hunter2+xyz%2F%26 refused", "form-encoded text"),
        (
            "application/x-www-form-urlencoded",
            b"status=refused&value=hunter2+xyz%2F%26",
            "a form answer",
        ),
    ],
    ids=["key", "percent", "plus", "form"],
)
def test_a_quoted_secret_is_masked_in_keys_headers_and_encoded_forms(
    answer_type: str, answer: bytes, where: str
) -> None:
    """A device can quote a sent secret as a key, percent-encoded or in a kept header:
    none of those copies reaches the stored cassette."""
    from tests.fixtures_harness import Cassette

    secret = "hunter2 xyz/&"
    cassette = Cassette("lab/quoted-forms")
    request = httpx.Request(
        "POST",
        "https://device.test/api/profiles",
        content=json.dumps({"name": "corp", "radiusPwd": secret}).encode(),
        headers={"content-type": "application/json"},
    )

    cassette.record(
        request,
        400,
        {"content-type": answer_type, "www-authenticate": f'Basic realm="{secret}"'},
        answer,
    )

    stored = json.dumps(cassette.interactions)
    for form in ("hunter2 xyz", "hunter2%20xyz", "hunter2+xyz"):
        assert form not in stored, where
    response = cassette.interactions[0]["response"]
    assert response["headers"]["www-authenticate"] == 'Basic realm="REDACTED"'
    assert "REDACTED" in json.dumps(response["body"]), where
