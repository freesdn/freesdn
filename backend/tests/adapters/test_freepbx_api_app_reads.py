# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreePBX reads when FreeSDN logs in with the API application (OAuth2).

Found on the lab FreePBX 17.0.33 (2026-12-07): with only the API application, 16 reads
failed with FreePBX's HTTP 401 (they use the admin AJAX endpoints, which take only the
web session) and four answered empty (installed modules, feature codes, SIP settings,
parking: admin-page scrapes that returned a login page's nothing). The PBX sync then
reported "0 trunks, 0 queues" without an error. And the web login took the word
"dashboard" as proof of success, which FreePBX 17's login and first-run pages contain.

Offline: GraphQL and the web session are fakes shaped like the lab box's answers.
"""

from __future__ import annotations

import asyncio

import pytest

from app.adapters.base import AdapterResult
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.freepbx.exceptions import (
    FreePBXApiError,
    FreePBXAuthError,
)
from app.adapters.freepbx.rest_client import WEB_LOGIN_NEEDED, FreePBXRestClient
from app.modules.voip.service import _sync_fetch

# The page FreePBX 17 serves an admin URL without a session while no admin user exists
# (views/obe.php), cut to what matters: it contains "dashboard" and "invalid".
FIRST_RUN_PAGE = (
    "<title>FreePBX Administration</title><a href='config.php?display=dashboard'>x</a>"
    "<form method='post' id='loginform'><input name='username'>"
    "<input type='password' name='password1'><input type='password' name='password2'>"
    "<span>Invalid</span></form>"
)
# views/login.php: the login form once an admin user exists.
LOGIN_PAGE = (
    '<a href="config.php?display=dashboard">x</a><form id="loginform" method="post" role="form">'
    '<input type="text" name="username" value=""><input type="password" name="password" value="">'
    "</form>"
)
ADMIN_PAGE = '<div id="page"><a href="config.php?logout=true">Logout</a> dashboard</div>'


class _Resp:
    def __init__(self, status: int, text: str) -> None:
        self.status = status
        self._text = text

    async def text(self) -> str:
        return self._text


class _Ctx:
    def __init__(self, resp: _Resp) -> None:
        self._resp = resp

    async def __aenter__(self) -> _Resp:
        return self._resp

    async def __aexit__(self, *_a) -> bool:
        return False


class _Session:
    """Answers GET and POST from queues; records every request."""

    def __init__(self, gets=(), posts=()) -> None:
        self.gets = list(gets)
        self.posts = list(posts)
        self.requests: list[tuple[str, str]] = []

    def get(self, url, **_k):
        self.requests.append(("GET", url))
        return _Ctx(_Resp(*self.gets.pop(0)))

    def post(self, url, **_k):
        self.requests.append(("POST", url))
        return _Ctx(_Resp(*self.posts.pop(0)))


def _client(*, mode: str = "oauth2", password: str = "", session=None) -> FreePBXRestClient:
    client = FreePBXRestClient(
        host="pbx.example.test",
        username="admin",
        password=password,
        api_client_id="cid" if mode == "oauth2" else None,
        api_client_secret="csec" if mode == "oauth2" else None,
    )
    client._auth_mode = mode
    client._api_available = True
    client._session = session if session is not None else _Session()
    if mode == "session":
        client._web_session = True
    return client


def _graphql_returning(client: FreePBXRestClient, data: dict) -> list[str]:
    queries: list[str] = []

    async def _fake(query, variables=None, *, operation_name=None, idempotent=False):
        queries.append(query)
        return data

    client._graphql = _fake  # type: ignore[assignment]
    return queries


def _graphql_raising(client: FreePBXRestClient, exc: Exception) -> None:
    async def _fake(query, variables=None, *, operation_name=None, idempotent=False):
        raise exc

    client._graphql = _fake  # type: ignore[assignment]


# ── Reads GraphQL covers ─────────────────────────────────────────────────────


async def test_installed_modules_come_from_graphql_by_raw_name():
    """fetchInstalledModules carries the raw name in ``name``; ``rawname`` is empty."""
    client = _client()
    queries = _graphql_returning(
        client,
        {
            "fetchInstalledModules": {
                "modules": [{"name": "core"}, {"name": "api"}, {"name": "core"}, {}]
            }
        },
    )
    assert await client.get_installed_modules() == ["api", "core"]
    assert "rawname" not in queries[0]
    assert client._session.requests == []  # no admin page, no web login


async def test_system_status_does_not_ask_for_fields_freepbx_fails_on():
    """``id`` is never filled by fetchAsteriskDetails: FreePBX 17 failed the whole read."""
    client = _client()
    queries = _graphql_returning(
        client, {"fetchAsteriskDetails": {"asteriskVersion": "22.12.0", "needReload": False}}
    )
    assert (await client.get_system_status())["asteriskVersion"] == "22.12.0"
    fields = queries[0].replace("{", " ").replace("}", " ").split()
    assert "id" not in fields
    assert {"asteriskVersion", "needReload", "amiStatus"} <= set(fields)


async def test_announcements_keep_the_ajax_grid_shape():
    client = _client()
    _graphql_returning(
        client,
        {
            "allAnnouncements": {
                "announcements": [
                    {
                        "announcement_id": 3,
                        "description": "Closed",
                        "allow_skip": True,
                        "return_ivr": False,
                        "noanswer": None,
                        "repeat_msg": 0,
                    }
                ]
            }
        },
    )
    assert await client.list_announcements() == [
        {
            "announcement_id": 3,
            "description": "Closed",
            "allow_skip": "1",
            "return_ivr": "0",
            "noanswer": "0",
            "repeat_msg": 0,
        }
    ]


async def test_system_recordings_keep_the_ajax_grid_shape():
    client = _client()
    _graphql_returning(
        client,
        {
            "fetchAllRecordings": {
                "recordings": [
                    {
                        "id": "1",
                        "name": "welcome",
                        "description": None,
                        "playback": ["custom/welcome", "custom/menu"],
                        "languages": ["en", "fr"],
                    }
                ]
            }
        },
    )
    assert await client.list_system_recordings() == [
        {
            "id": "1",
            "displayname": "welcome",
            "description": "",
            "filename": "custom/welcome, custom/menu",
            "languages": "en, fr",
        }
    ]


async def test_backup_jobs_come_from_graphql():
    client = _client()
    _graphql_returning(
        client,
        {
            "fetchAllBackupConfigurations": {
                "backupConfigurations": [{"id": "a1", "name": "nightly", "description": None}]
            }
        },
    )
    assert await client.list_backup_jobs() == [{"id": "a1", "name": "nightly", "description": ""}]


@pytest.mark.parametrize(
    "method, message",
    [
        ("list_system_recordings", "Sorry unable to find the system recordings"),
        ("list_backup_jobs", "Sorry unable to find the backup configurations"),
    ],
)
async def test_freepbx_nothing_found_400_is_an_empty_list(method, message):
    """The lab box answers an empty list with HTTP 400 and this message."""
    client = _client()
    _graphql_raising(
        client,
        FreePBXApiError(f"FreePBX GraphQL returned HTTP 400: {message}", status_code=400),
    )
    assert await getattr(client, method)() == []


async def test_another_graphql_400_is_an_error_not_an_empty_list():
    client = _client()
    _graphql_raising(
        client,
        FreePBXApiError(
            'FreePBX GraphQL returned HTTP 400: Cannot query field "x"', status_code=400
        ),
    )
    with pytest.raises(FreePBXApiError, match="Cannot query field"):
        await client.list_backup_jobs()


async def test_graphql_http_400_shows_freepbx_message_not_the_body():
    body = '{"errors":[{"message":"Sorry unable to find the system recordings"}]}'
    client = _client(session=_Session(posts=[(400, body)]))

    async def _tok():
        return "tok"

    client._ensure_oauth2_token = _tok  # type: ignore[assignment]
    with pytest.raises(FreePBXApiError) as caught:
        await client._graphql("{ fetchAllRecordings { status } }", idempotent=True)
    assert caught.value.status_code == 400
    assert str(caught.value).endswith("Sorry unable to find the system recordings")

    plain = _client(session=_Session(posts=[(500, "<html>secret-ish page</html>")]))
    plain._ensure_oauth2_token = _tok  # type: ignore[assignment]
    with pytest.raises(FreePBXApiError) as caught:
        await plain._graphql("{ x }", idempotent=True)
    assert "body not shown" in str(caught.value)
    assert "secret-ish" not in str(caught.value)


# ── Reads only the web pages offer ───────────────────────────────────────────


@pytest.mark.parametrize(
    "method",
    ["list_trunks", "list_queues", "list_ivrs", "get_feature_codes", "get_parking_config",
     "get_sip_settings", "list_ami_managers"],
)
async def test_web_only_reads_without_a_web_password_say_so(method):
    """No 401 from FreePBX, no empty list: the reason, and no request at all."""
    client = _client(password="")
    with pytest.raises(FreePBXApiError) as caught:
        await getattr(client, method)()
    assert str(caught.value) == WEB_LOGIN_NEEDED
    assert client._session.requests == []


async def test_a_graphql_failure_without_a_web_password_is_reported_as_itself():
    client = _client(password="")
    _graphql_raising(client, FreePBXApiError("FreePBX GraphQL error: boom", status_code=200))
    with pytest.raises(FreePBXApiError, match="boom"):
        await client.list_announcements()


async def test_web_only_reads_with_a_web_password_log_in_once():
    session = _Session(gets=[(200, '{"data": []}'), (200, '{"data": []}')])
    client = _client(password="pw", session=session)
    logins = 0

    async def _login():
        nonlocal logins
        logins += 1
        await asyncio.sleep(0)
        client._web_session = True

    client._web_login = _login  # type: ignore[assignment]
    await asyncio.gather(client.list_trunks(), client.list_queues())
    assert logins == 1
    assert len(session.requests) == 2


async def test_ajax_401_logs_in_again_once():
    """FreePBX 17 answers an expired session with 401; only 403 used to re-login."""
    session = _Session(gets=[(401, "{}"), (200, '{"data": [{"trunkid": "1"}]}')])
    client = _client(mode="session", password="pw", session=session)
    logins = 0

    async def _login():
        nonlocal logins
        logins += 1

    client._web_login = _login  # type: ignore[assignment]
    assert await client.list_trunks() == [{"trunkid": "1"}]
    assert logins == 1


async def test_admin_page_still_asking_for_the_login_raises_after_one_relogin():
    session = _Session(gets=[(200, LOGIN_PAGE), (200, LOGIN_PAGE)])
    client = _client(mode="session", password="pw", session=session)
    logins = 0

    async def _login():
        nonlocal logins
        logins += 1

    client._web_login = _login  # type: ignore[assignment]
    with pytest.raises(FreePBXAuthError):
        await client.get_feature_codes()
    assert logins == 1


async def test_admin_page_http_error_is_an_error_not_an_empty_dict():
    client = _client(mode="session", password="pw", session=_Session(gets=[(500, "oops")]))
    with pytest.raises(FreePBXApiError, match="HTTP 500"):
        await client.get_parking_config()


async def test_admin_page_scrapes_read_either_quote_style():
    page = (
        "<input name='externip' value='203.0.113.7'><input name=\"rtpstart\" value=\"10000\">"
        "<input name='__csrf_magic' value='x'><input name='blank' value=''>"
        "<td><input value='*97'></td><td><input value=\"*98\"></td>"
    )
    client = _client(mode="session", password="pw", session=_Session(gets=[(200, page)] * 2))
    assert await client.get_sip_settings() == {"externip": "203.0.113.7", "rtpstart": "10000"}
    assert await client.get_feature_codes() == ["*97", "*98"]


# ── The web login itself ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "landing, reason",
    [
        (LOGIN_PAGE, "still on the login page"),
        (FIRST_RUN_PAGE, "no admin user yet"),
        (LOGIN_PAGE.replace("</form>", "<p>Invalid Username or Password</p></form>"),
         "invalid credentials"),
    ],
)
async def test_web_login_that_lands_on_a_login_form_fails(landing, reason):
    """Both pages contain "dashboard", which the old check took as success."""
    session = _Session(gets=[(200, LOGIN_PAGE)], posts=[(200, landing)])
    client = _client(mode="session", password="pw", session=session)
    client._web_session = False
    with pytest.raises(FreePBXAuthError, match=reason):
        await client._web_login()
    assert client._web_session is False


async def test_web_login_that_lands_on_an_admin_page_succeeds():
    session = _Session(gets=[(200, LOGIN_PAGE)], posts=[(200, ADMIN_PAGE)])
    client = _client(mode="oauth2", password="pw", session=session)
    await client._web_login()
    assert client._web_session is True


# ── Adapter and sync ─────────────────────────────────────────────────────────


async def test_voicemail_boxes_without_ami_fail_instead_of_answering_none():
    adapter = FreePBXAdapter(host="pbx.example.test", username="admin", password="x")
    adapter._rest._api_available = True
    result = await adapter.list_voicemail_boxes()
    assert result.success is False
    assert "AMI" in (result.error or "")


async def test_system_info_takes_the_asterisk_version_from_the_api_without_ami():
    adapter = FreePBXAdapter(host="pbx.example.test", username="admin", password="x")
    adapter._rest._api_available = True

    async def _status():
        return {"asteriskVersion": "22.12.0", "needReload": False}

    adapter._rest.get_system_status = _status  # type: ignore[assignment]
    result = await adapter.get_system_info()
    assert result.data["asterisk_version"] == "22.12.0"


async def _result(value):
    return value


async def test_sync_reports_a_failed_read_as_an_error():
    data, error = await _sync_fetch(_result(AdapterResult.fail(error="no web login")), "Trunk")
    assert data == []
    assert error == "Trunk: no web login"


async def test_sync_keeps_dict_reads_dicts_on_failure():
    for label in ("SIP settings", "Parking config"):
        data, error = await _sync_fetch(_result(AdapterResult.fail(error="x")), label)
        assert data == {}
        assert error


async def test_sync_passes_data_through():
    data, error = await _sync_fetch(_result(AdapterResult.ok(data=[{"a": 1}])), "Queue")
    assert (data, error) == ([{"a": 1}], None)
    data, error = await _sync_fetch(_result(AdapterResult.ok(data=None)), "Queue")
    assert (data, error) == ([], None)


# ── FreePBX's setup wizard still open ────────────────────────────────────────

# The lab's FreePBX 17 served this (trimmed) for every admin page while its Sound
# Languages step was pending: no settings, a language form named oobe...
WIZARD_PAGE = (
    "<title>FreePBX Administration</title><form method=\"POST\" id=\"localeForm\">"
    "<select class=\"form-control\" id=\"oobeSoundLang\" name=\"oobeSoundLang\">"
    "<option value=\"en\">English</option></select>"
    "<select class=\"form-control\" id=\"oobeGuiLang\" name=\"oobeGuiLang\">"
    "<option value=\"en_US\">English</option></select>"
    "<button id=\"submitOobe\" class=\"btn btn-default\">Submit</button></form>"
)


@pytest.mark.parametrize("read", ["get_sip_settings", "get_parking_config", "get_feature_codes"])
async def test_admin_page_showing_the_setup_wizard_is_an_error_not_empty(read):
    client = _client(mode="session", password="pw", session=_Session(gets=[(200, WIZARD_PAGE)]))
    with pytest.raises(FreePBXApiError, match="first-run setup is not finished"):
        await getattr(client, read)()


async def test_a_settings_page_with_oobe_in_its_text_still_reads():
    page = "<p>See the oobe notes</p><input name='externip' value='203.0.113.7'>"
    client = _client(mode="session", password="pw", session=_Session(gets=[(200, page)]))
    assert await client.get_sip_settings() == {"externip": "203.0.113.7"}


# ── Settings pages read as a browser shows them (lab FreePBX 17.0.33, 2026-12-08) ──

# The shapes of the real sipsettings and parking pages: a yes/no group whose checked
# button is the first, FreePBX's upper-case SELECTED, a value before its name, a select
# without a selected option, codec checkboxes, a filled-in TURN password, a textarea and
# the destination picker (goto0 plus one select per category).
SETTINGS_PAGE = """
<form>
<input type="hidden" name="category" value="general">
<input type="radio" name="strictrtp" id="strictrtpyes" value="yes" checked>
<input type="radio" name="strictrtp" id="strictrtpno" value="no">
<input type="radio" name="taskprocessor_overload_trigger" value="global">
<input type="radio" name="taskprocessor_overload_trigger" value="pjsip_only" CHECKED>
<input type="radio" name="taskprocessor_overload_trigger" value="none">
<input type="radio" name="udpbindip-0.0.0.0" value="on" checked>
<input type="radio" name="udpbindip-0.0.0.0" value="off">
<input type="radio" name="pjsip_debug" value="yes"><input type="radio" name="pjsip_debug" value="no">
<input value="10000" type="number" name="rtpstart">
<input type="checkbox" name="voicecodecs[ulaw]" value="1" checked>
<input type="checkbox" name="voicecodecs[g729]" value="1">
<input type="password" name="turnpassword" value="fixture-turn-secret">
<select name="t38pt_udptl"><option value="no">No</option>
  <option value="yes,redundancy" SELECTED>Yes with redundancy</option></select>
<select name="pjsipcertid"><option value="1">default</option><option value="2">other</option></select>
<select name="rvolume"><option value="">Default</option><option value="4">4</option></select>
<textarea name="cidpp">Parked: </textarea>
<select name="goto0"><option value="">== choose one ==</option>
  <option value="Announcements">Announcements</option>
  <option value="Terminate_Call" selected="selected">Terminate Call</option></select>
<select name="Announcements0"><option value="app-announcement-1,s,1">Welcome</option></select>
<select name="Terminate_Call0"><option value="app-blackhole,hangup,1">Hangup</option>
  <option value="app-blackhole,busy,1" selected>Busy</option></select>
<input type="submit" name="submit" value="Submit">
</form>
"""


async def test_a_settings_page_reads_as_the_browser_shows_it():
    client = _client(mode="session", password="pw", session=_Session(gets=[(200, SETTINGS_PAGE)]))
    got = await client.get_sip_settings()
    assert got == {
        "strictrtp": "yes",
        "taskprocessor_overload_trigger": "pjsip_only",
        "udpbindip-0.0.0.0": "on",
        "rtpstart": "10000",
        "voicecodecs[ulaw]": "1",
        "t38pt_udptl": "yes,redundancy",
        "pjsipcertid": "1",
        "cidpp": "Parked: ",
        "goto0": "Terminate_Call",
        "Terminate_Call0": "app-blackhole,busy,1",
    }
    # A radio group with nothing checked, an unticked box, an empty select and the
    # other categories of the destination picker are not settings; a password never is.
    assert "fixture-turn-secret" not in repr(got)


async def test_the_parking_page_reads_its_destination_and_checked_options():
    page = SETTINGS_PAGE.replace('name="category" value="general"', 'name="display" value="parking"')
    client = _client(mode="session", password="pw", session=_Session(gets=[(200, page)]))
    got = await client.get_parking_config()
    assert "display" not in got and "Announcements0" not in got
    assert (got["goto0"], got["Terminate_Call0"]) == ("Terminate_Call", "app-blackhole,busy,1")
