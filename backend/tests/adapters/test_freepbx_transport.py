# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreePBX OAuth2 GraphQL write-transport contract tests.

These lock the *shape* of the GraphQL mutations the FreePBX adapter sends —
the layer a live verification against pbx.example.test proved is easy to break
silently (the addExtension mutation rejected creates until ``email``/``name``
were defaulted, because those fields are NON_NULL).

No network: ``_graphql`` is replaced with a recorder that captures
``(query, variables)`` and returns a success block, so each write method's
mutation field, variable structure, and required-field defaults are asserted
offline. A second group locks in the FreePBX *limitation* — trunks, queues,
and IVRs have no GraphQL/REST write path, so their adapter methods must raise
rather than silently no-op.
"""
from __future__ import annotations

import asyncio

import aiohttp
import pytest

from app.adapters.freepbx.constants import REST_MAX_RETRIES
from app.adapters.freepbx.exceptions import FreePBXApiError, FreePBXConnectionError
from app.adapters.freepbx.rest_client import FreePBXRestClient


class _GqlRecorder:
    """Replaces ``_graphql``; records calls, returns an always-ok data block."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict | None]] = []

    async def __call__(self, query, variables=None, *, operation_name=None, idempotent=False):
        self.calls.append((query, variables))
        return _AlwaysOk()

    @property
    def last_query(self) -> str:
        return self.calls[-1][0]

    @property
    def last_vars(self) -> dict:
        return self.calls[-1][1] or {}


class _AlwaysOk(dict):
    """Truthy data block whose ``.get(field)`` is always a success payload."""

    def __bool__(self) -> bool:  # keep ``data_block or {}`` from discarding us
        return True

    def get(self, key, default=None):  # noqa: D102
        return {"status": True, "message": "ok"}


def _oauth_client() -> tuple[FreePBXRestClient, _GqlRecorder]:
    client = FreePBXRestClient(
        host="pbx.example.test",
        username="admin",
        password="x",
        api_client_id="cid",
        api_client_secret="csec",
    )
    client._auth_mode = "oauth2"  # bypass the live OAuth2 handshake
    rec = _GqlRecorder()
    client._graphql = rec  # type: ignore[assignment]
    return client, rec


# ── Extensions ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_create_extension_defaults_required_nonnull_fields():
    """Regression for the live-caught bug: addExtension's name/email are
    NON_NULL, so create must default them (and tech) or FreePBX 400s."""
    client, rec = _oauth_client()
    await client.create_extension("8000", {})
    assert "addExtension(input:$input)" in rec.last_query
    inp = rec.last_vars["input"]
    assert inp["extensionId"] == "8000"
    assert inp["tech"] == "pjsip"
    assert inp["name"] == "8000"  # defaults to the number
    assert inp["email"] == ""  # required-but-empty is allowed


@pytest.mark.asyncio
async def test_create_extension_uses_variables_not_interpolation():
    """Operator data rides GraphQL variables, never string-interpolated."""
    client, rec = _oauth_client()
    await client.create_extension("8000", {"name": "Front Desk"})
    assert "$input" in rec.last_query
    assert rec.last_vars["input"]["name"] == "Front Desk"
    # the operator value must NOT appear baked into the query text
    assert "Front Desk" not in rec.last_query


@pytest.mark.parametrize("key", ["extPassword", "extpassword"])
@pytest.mark.asyncio
async def test_a_sip_secret_is_refused_before_anything_is_sent(key):
    """FreePBX 17's addExtensionInput has no extPassword (GraphQL refused the whole
    create), and updateExtension answers success but keeps FreePBX's own secret
    (lab PBX, 2026-12-08): neither may report a secret as set."""
    client, rec = _oauth_client()
    for call in (
        client.create_extension("7921", {"name": "Lobby", key: "sip-s3cret"}),
        client.update_extension("7921", {key: "sip-s3cret"}),
    ):
        with pytest.raises(FreePBXApiError) as caught:
            await call
        assert "does not set an extension's SIP secret" in str(caught.value)
        assert "sip-s3cret" not in str(caught.value)
    assert rec.calls == []


@pytest.mark.asyncio
async def test_create_extension_without_a_secret_is_one_add():
    client, rec = _oauth_client()
    await client.create_extension("7921", {"name": "Lobby", "extpassword": ""})
    assert len(rec.calls) == 1
    assert "addExtension(input:$input)" in rec.last_query


@pytest.mark.asyncio
async def test_the_extension_secret_is_read_with_variables():
    seen: list[tuple[str, dict | None, bool]] = []

    async def _fake_graphql(query, variables=None, *, operation_name=None, idempotent=False):
        seen.append((query, variables, idempotent))
        return {"fetchExtension": {"status": True, "user": {"extPassword": "a" * 32}}}

    client, _ = _oauth_client()
    client._graphql = _fake_graphql  # type: ignore[assignment]
    assert await client.get_extension_secret("7921") == "a" * 32
    query, variables, idempotent = seen[0]
    assert "fetchExtension(extensionId: $id)" in query and "extPassword" in query
    assert variables == {"id": "7921"} and idempotent is True


@pytest.mark.parametrize(
    "answer",
    [{}, {"fetchExtension": None}, {"fetchExtension": {"status": False, "user": None}},
     {"fetchExtension": {"status": True, "user": {"extPassword": ""}}}],
)
@pytest.mark.asyncio
async def test_no_extension_secret_reads_as_none(answer):
    async def _fake_graphql(query, variables=None, *, operation_name=None, idempotent=False):
        return answer

    client, _ = _oauth_client()
    client._graphql = _fake_graphql  # type: ignore[assignment]
    assert await client.get_extension_secret("7921") is None


@pytest.mark.asyncio
async def test_reading_the_extension_secret_needs_the_admin_api():
    client, rec = _oauth_client()
    client._auth_mode = "session"
    with pytest.raises(FreePBXApiError):
        await client.get_extension_secret("7921")
    assert rec.calls == []


@pytest.mark.asyncio
async def test_update_extension_mutation_and_input():
    client, rec = _oauth_client()
    await client.update_extension("8000", {"name": "X"})
    assert "updateExtension(input:$input)" in rec.last_query
    assert rec.last_vars["input"]["extensionId"] == "8000"


@pytest.mark.asyncio
async def test_delete_extension_mutation():
    client, rec = _oauth_client()
    await client.delete_extension("8000")
    assert "deleteExtension(input:$input)" in rec.last_query


# ── Inbound routes (DIDs) ───────────────────────────────────────────────


@pytest.mark.asyncio
async def test_create_did_mutation_and_destination():
    client, rec = _oauth_client()
    await client.create_did(
        {"extension": "15551234", "description": "d", "destination": "app-blackhole,hangup,1"}
    )
    assert "addInboundRoute(input:$input)" in rec.last_query
    inp = rec.last_vars["input"]
    assert inp["extension"] == "15551234"
    assert inp["destination"] == "app-blackhole,hangup,1"


@pytest.mark.asyncio
async def test_update_did_threads_old_keys():
    """Inbound routes are keyed by (extension, cidnum); update must thread the
    old key so FreePBX can locate the row."""
    client, rec = _oauth_client()
    await client.update_did("15551234/8005551212", {"description": "new"})
    assert "updateInboundRoute(input:$input)" in rec.last_query
    inp = rec.last_vars["input"]
    assert inp["oldExtension"] == "15551234"
    assert inp["oldCidnum"] == "8005551212"


@pytest.mark.asyncio
async def test_delete_did_by_id():
    client, rec = _oauth_client()
    await client.delete_did("15551234/")
    assert "removeInboundRoute(input:$input)" in rec.last_query
    assert rec.last_vars["input"] == {"id": "15551234/"}


# ── Ring groups ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_create_ring_group_mutation():
    client, rec = _oauth_client()
    await client.create_ring_group({"groupNumber": "600", "description": "Sales"})
    assert "addRingGroup(input:$input)" in rec.last_query


@pytest.mark.asyncio
async def test_update_ring_group_sets_group_number():
    client, rec = _oauth_client()
    await client.update_ring_group("600", {"description": "Sales"})
    assert "updateRingGroup(input:$input)" in rec.last_query
    assert rec.last_vars["input"]["groupNumber"] == "600"


@pytest.mark.asyncio
async def test_delete_ring_group_mutation():
    # FreePBX 17 types DeleteRingGroupInput.groupNumber as Int! and refuses "600"
    # (lab FreePBX 17.0.33, 2026-12-07).
    client, rec = _oauth_client()
    await client.delete_ring_group("600")
    assert "deleteRingGroup(input:$input)" in rec.last_query
    assert rec.last_vars["input"] == {"groupNumber": 600}


@pytest.mark.asyncio
@pytest.mark.parametrize("grpnum", ["", "6a0", "-600", "6 00", "\u0666\u0660\u0660"])
async def test_delete_ring_group_refuses_a_number_that_is_not_digits(grpnum):
    client, rec = _oauth_client()
    with pytest.raises(FreePBXApiError):
        await client.delete_ring_group(grpnum)
    assert rec.calls == []


# ── Write-result unwrapping ─────────────────────────────────────────────


def _bare_client(password=None, secret=None):
    client = FreePBXRestClient.__new__(FreePBXRestClient)
    client.password = password
    client.api_client_secret = secret
    return client


def test_gql_write_result_raises_on_status_false():
    with pytest.raises(FreePBXApiError, match="boom"):
        _bare_client()._gql_write_result(
            {"addExtension": {"status": False, "message": "boom"}}, "addExtension"
        )


def test_gql_write_result_returns_payload_on_success():
    out = _bare_client()._gql_write_result(
        {"addExtension": {"status": True, "message": "created"}}, "addExtension"
    )
    assert out == {"status": True, "message": "created"}


def test_a_provider_message_with_a_sent_credential_is_hidden():
    """26.11.3: the PBX's error text reaches logs; one echoing a secret is hidden."""
    client = _bare_client(password="hunter2-secret")
    with pytest.raises(FreePBXApiError) as raised:
        client._gql_write_result(
            {"addExtension": {"status": False, "message": "bad login hunter2-secret"}},
            "addExtension",
        )
    assert "hunter2-secret" not in str(raised.value)


# ── OAuth2 requirement ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_writes_require_oauth2_mode():
    """In session (non-OAuth2) mode, GraphQL writes refuse up front."""
    client = FreePBXRestClient(host="pbx.example.test", username="admin", password="x")
    assert client._auth_mode == "session"
    for coro in (
        client.create_extension("8000", {}),
        client.create_did({"destination": "x"}),
        client.create_ring_group({"groupNumber": "600"}),
    ):
        with pytest.raises(FreePBXApiError, match="OAuth2"):
            await coro


# ── FreePBX limitation: trunks / queues / IVR have no write transport ────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,args",
    [
        ("create_trunk", ({},)),
        ("update_trunk", ("1", {})),
        ("delete_trunk", ("1",)),
        ("create_queue", ({},)),
        ("update_queue", ("700", {})),
        ("delete_queue", ("700",)),
        ("create_ivr", ({},)),
        ("update_ivr", ("1", {})),
        ("delete_ivr", ("1",)),
    ],
)
async def test_unsupported_writes_raise(method, args):
    """Trunks, queues, and IVRs have no GraphQL/REST write path on FreePBX —
    the adapter must raise (so the staged apply surfaces a clear error)
    rather than silently succeed. Locks the documented limitation."""
    client, rec = _oauth_client()
    with pytest.raises(FreePBXApiError) as err:
        await getattr(client, method)(*args)
    # It says why, even with the API application set up (it used to ask for it).
    assert "FreePBX's API has no way to change" in str(err.value)
    assert "OAuth2" not in str(err.value)
    assert rec.calls == []


# ── Response PARSING (FreeSDN correctly reads a real FreePBX response) ────
#
# The write-shape tests above assert what FreeSDN SENDS; these assert that the
# read methods correctly PARSE the shapes FreePBX returns. A _DataStub returns
# a fixed GraphQL ``data`` block so the parse/normalize path is exercised.


def _client_returning(data: dict):
    client, _ = _oauth_client()

    async def _fake_graphql(query, variables=None, *, operation_name=None, idempotent=False):
        return data

    client._graphql = _fake_graphql  # type: ignore[assignment]
    return client


@pytest.mark.asyncio
async def test_list_dids_parses_inbound_routes_envelope():
    client = _client_returning(
        {
            "allInboundRoutes": {
                "inboundRoutes": [
                    {"id": "15551234/", "extension": "15551234", "description": "Main"},
                    {"id": "18005551212/", "extension": "18005551212", "description": "TF"},
                ],
                "totalCount": 2,
            }
        }
    )
    rows = await client.list_dids()
    assert [r["extension"] for r in rows] == ["15551234", "18005551212"]


@pytest.mark.asyncio
async def test_get_system_status_parses_need_reload():
    client = _client_returning(
        {"fetchAsteriskDetails": {"needReload": True, "version": "20.5.0", "status": "running"}}
    )
    status = await client.get_system_status()
    assert status["needReload"] is True
    assert status["version"] == "20.5.0"


@pytest.mark.asyncio
async def test_list_dids_empty_envelope_is_safe():
    """A missing/empty envelope must normalize to [] (not raise)."""
    client = _client_returning({"allInboundRoutes": {"inboundRoutes": None}})
    assert await client.list_dids() == []


# ── Transport resilience: idempotent reads retry transient blips ─────────


class _Resp:
    def __init__(self, status, text):
        self.status = status
        self._text = text

    async def text(self):
        return self._text


class _FlakyCtx:
    def __init__(self, session, call_n):
        self._session = session
        self._call_n = call_n

    async def __aenter__(self):
        if self._call_n <= self._session.fail_times:
            # A dropped connection: the transient blip io_policy replays for a
            # read. (A bare ClientError is not a real failure mode.)
            raise self._session.exc
        return _Resp(200, '{"data": {"ok": 1}}')

    async def __aexit__(self, *a):
        return False


class _FlakySession:
    def __init__(self, fail_times: int, exc: BaseException | None = None):
        self.fail_times = fail_times
        self.calls = 0
        self.exc = exc if exc is not None else aiohttp.ServerDisconnectedError()

    def post(self, *a, **k):
        self.calls += 1
        return _FlakyCtx(self, self.calls)


def _client_with_session(session) -> FreePBXRestClient:
    # Build directly (not via _oauth_client, which stubs out _graphql) so the
    # REAL _graphql runs against the fake session.
    client = FreePBXRestClient(
        host="pbx.example.test",
        username="admin",
        password="x",
        api_client_id="cid",
        api_client_secret="csec",
    )
    client._auth_mode = "oauth2"
    client._session = session

    async def _tok():
        return "tok"

    client._ensure_oauth2_token = _tok  # type: ignore[assignment]
    return client


async def _no_sleep(*_a, **_k):
    return None


@pytest.mark.asyncio
async def test_graphql_idempotent_read_retries_transient(monkeypatch):
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    # All but the last allowed attempt blip, so the read still succeeds.
    session = _FlakySession(fail_times=REST_MAX_RETRIES - 1)
    client = _client_with_session(session)
    data = await client._graphql("{ ok }", idempotent=True)
    assert data == {"ok": 1}
    assert session.calls == REST_MAX_RETRIES  # retried up to the cap


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [TimeoutError(), aiohttp.ServerTimeoutError("slow")])
async def test_graphql_idempotent_read_is_not_retried_on_timeout(monkeypatch, exc):
    """io_policy: a PBX that timed out is not asked again (old code: 3 sends)."""
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    session = _FlakySession(fail_times=REST_MAX_RETRIES, exc=exc)
    client = _client_with_session(session)
    with pytest.raises(FreePBXConnectionError):
        await client._graphql("{ ok }", idempotent=True)
    assert session.calls == 1


@pytest.mark.asyncio
async def test_graphql_write_does_not_retry(monkeypatch):
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    session = _FlakySession(fail_times=1)  # single blip
    client = _client_with_session(session)
    with pytest.raises(FreePBXConnectionError):
        await client._graphql("mutation { x }")  # idempotent defaults False
    assert session.calls == 1  # writes are NOT auto-retried (no double-write)


@pytest.mark.asyncio
async def test_get_ring_group_finds_the_graphql_group_number():
    # The API application's list carries groupNumber (an Int), not grpnum.
    client, rec = _oauth_client()

    async def graphql(query, variables=None, **_):
        rec.calls.append((query, variables))
        return {"fetchAllRingGroups": {"ringgroups": [
            {"id": "1", "groupNumber": 7961, "description": "Sales"},
        ]}}

    client._graphql = graphql
    assert (await client.get_ring_group("7961"))["description"] == "Sales"
    assert await client.get_ring_group("7962") is None


@pytest.mark.asyncio
async def test_no_ring_groups_is_an_empty_list_not_the_web_login():
    # FreePBX 17.0.33 answers an empty ring-group list with HTTP 400 and a comma in
    # its wording; the client fell back to the web pages and asked for the web login.
    client, rec = _oauth_client()

    async def graphql(query, variables=None, **_):
        rec.calls.append((query, variables))
        raise FreePBXApiError(
            "FreePBX GraphQL error: Sorry, unable to find any ringgroup", status_code=400
        )

    async def no_web_pages(*_a, **_k):
        raise AssertionError("an empty list must not fall back to the web pages")

    client._graphql = graphql
    client._ajax_get = no_web_pages
    assert await client.list_ring_groups() == []
    assert await client.get_ring_group("7961") is None
