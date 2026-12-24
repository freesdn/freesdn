# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The clients a change group reaches count each write's answer for the staged
apply that sent it: accepted, refused, or lost. The staging chokepoint reads that
count instead of the adapter's word for what the device took."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters.apply_context import (
    answered_as_refused,
    count_device_write,
    counting_device_writes,
)
from app.adapters.exceptions import (
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterTimeoutError,
    AdapterUnreadableWriteError,
)


def _from(outer: BaseException, inner: BaseException) -> BaseException:
    outer.__cause__ = inner
    return outer


def _status(code: int) -> httpx.HTTPStatusError:
    request = httpx.Request("POST", "https://192.0.2.1/x")
    return httpx.HTTPStatusError("", request=request, response=httpx.Response(code))


async def _answer(value: Any = "ok") -> Any:
    return value


async def _refused() -> Any:
    raise AdapterError("the device said no", adapter_id="test")


async def _lost() -> Any:
    raise httpx.ReadTimeout("no answer")


async def test_outside_a_staged_apply_nothing_is_counted() -> None:
    assert await count_device_write(_answer()) == "ok"


async def test_each_answer_is_counted_once() -> None:
    async def _relogin_retry() -> Any:
        # A client that re-sends from inside a counted write counts it once.
        return await count_device_write(_answer())

    with counting_device_writes() as ledger:
        await count_device_write(_answer())
        await count_device_write(_relogin_retry())
        with pytest.raises(AdapterError):
            await count_device_write(_refused())
        with pytest.raises(httpx.ReadTimeout):
            await count_device_write(_lost())

    assert (ledger.accepted, ledger.refused, ledger.lost) == (2, 1, 1)


@pytest.mark.parametrize(
    ("raised", "counted"),
    [
        pytest.param(AdapterError("the device said no", adapter_id="t"), "refused", id="refusal"),
        pytest.param(httpx.ConnectError("refused"), "refused", id="never sent"),
        pytest.param(TypeError("unparsable reply"), "lost", id="reply not understood"),
        pytest.param(KeyError("result"), "lost", id="reply without a field"),
        pytest.param(httpx.ReadTimeout("no answer"), "lost", id="answer lost"),
        # E708: counted as nothing, so the change said that it had sent none.
        pytest.param(asyncio.CancelledError(), "lost", id="stopped while the device had it"),
        pytest.param(
            AdapterConnectionError("breaker open"), "refused", id="checked before sending"
        ),
        pytest.param(
            _from(AdapterConnectionError("failed"), httpx.CloseError("closed")),
            "lost",
            id="connection closed after sending",
        ),
        pytest.param(
            _from(AdapterConnectionError("failed"), RecursionError("too deep")),
            "lost",
            id="reply broke the decoder",
        ),
        pytest.param(
            _from(AdapterConnectionError("HTTP 400"), _status(400)),
            "refused",
            id="wraps the device's answer",
        ),
        pytest.param(
            _from(AdapterConnectionError("HTTP 302"), _status(302)),
            "lost",
            id="wraps a redirect",
        ),
        pytest.param(
            _from(AdapterConnectionError("HTTP 503"), _status(503)),
            "lost",
            id="wraps a server error",
        ),
        pytest.param(
            _from(AdapterTimeoutError("timed out"), httpx.ConnectTimeout("no route")),
            "refused",
            id="timed out connecting",
        ),
        pytest.param(AdapterTimeoutError("timed out"), "lost", id="timed out after sending"),
        pytest.param(
            _from(
                AdapterConnectionError("failed"),
                _from(AdapterConnectionError("inner"), httpx.CloseError("closed")),
            ),
            "lost",
            id="wraps a client error that was lost",
        ),
    ],
)
async def test_only_an_answered_refusal_or_an_unsent_write_is_refused(raised, counted) -> None:
    """A client that raised something other than its own error could not read the
    device's reply: the write may have been made."""

    async def _send() -> Any:
        raise raised

    with counting_device_writes() as ledger:
        with pytest.raises(type(raised)):
            await count_device_write(_send())

    assert (ledger.refused, ledger.lost) == ((1, 0) if counted == "refused" else (0, 1))


async def test_a_refusal_alone_is_not_a_change() -> None:
    with counting_device_writes() as ledger:
        with pytest.raises(AdapterError):
            await count_device_write(_refused())

    assert not ledger.took_any()


def _wrapped(module: str, cls: str):
    import importlib

    return getattr(importlib.import_module(module), cls)


# (client class, its counted entry, a write, a read) for each client a group reaches.
_CLIENTS = [
    pytest.param(
        ("app.adapters.opnsense.client", "OPNsenseClient", "_request"),
        ("POST", "/api/firewall/alias/addItem"),
        ("POST", "/api/firewall/alias/searchItem"),
        id="opnsense",
    ),
    pytest.param(
        ("app.adapters.mikrotik.client", "MikroTikClient", "_request"),
        ("PUT", "/interface/vlan"),
        ("GET", "/interface/vlan"),
        id="routeros",
    ),
    pytest.param(
        ("app.adapters.pfsense.client", "PfSenseClient", "_request"),
        ("POST", "/api/v2/firewall/alias"),
        ("GET", "/api/v2/firewall/aliases"),
        id="pfsense",
    ),
    pytest.param(
        ("app.adapters.omada.client", "OmadaApiClient", "_request"),
        ("POST", "/sites/s1/setting/lan/networks"),
        ("GET", "/sites/s1/setting/lan/networks"),
        id="omada",
    ),
    pytest.param(
        ("app.adapters.unifi.client", "UniFiClient", "_request"),
        ("PUT", "/rest/networkconf/n1"),
        ("GET", "/rest/networkconf"),
        id="unifi",
    ),
    pytest.param(
        ("app.adapters.openwrt.client", "OpenWRTClient", "call"),
        ("uci", "set"),
        ("uci", "get"),
        id="openwrt",
    ),
]


@pytest.mark.parametrize(("where", "write", "read"), _CLIENTS)
async def test_every_client_a_group_reaches_counts_its_writes(where, write, read) -> None:
    module, cls, entry = where
    inner = "_call_uncounted" if entry == "call" else "_request_uncounted"
    sent = AsyncMock(return_value={})
    # OpenWrt counts only the write itself (_raw_call), after its session is renewed.
    client = SimpleNamespace(
        **{inner: sent},
        _raw_call=sent,
        _ensure_session=AsyncMock(),
        _refuse_read_only_write=lambda *_a: None,
    )
    send = getattr(_wrapped(module, cls), entry)

    with counting_device_writes() as ledger:
        await send(client, *write)
        await send(client, *read)
        sent.side_effect = httpx.ReadTimeout("no answer")
        with pytest.raises(httpx.ReadTimeout):
            await send(client, *write)
        sent.side_effect = AdapterError("no", adapter_id="test")
        with pytest.raises(AdapterError):
            await send(client, *write)

    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 1, 1)
    assert sent.await_count == 4


async def test_an_openwrt_login_that_timed_out_counts_no_write() -> None:
    """the count began before the session was renewed, so a
    login that timed out was counted as a write that may have been made, and the change
    needed reconciliation though the write never left."""
    from app.adapters.apply_context import apply_window
    from app.adapters.openwrt.client import OpenWRTClient

    client = OpenWRTClient(host="192.0.2.1", username="root", password="x", port=80)
    client._ensure_session = AsyncMock(side_effect=httpx.ReadTimeout("login"))  # type: ignore[method-assign]
    sent = AsyncMock(return_value={})
    client._raw_call = sent  # type: ignore[method-assign]
    with apply_window(), counting_device_writes() as ledger:
        with pytest.raises(httpx.ReadTimeout):
            await client.call("uci", "set", {"config": "network"})

    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 0)
    sent.assert_not_awaited()


async def test_opnsense_answers_are_counted_through_its_parser(monkeypatch) -> None:
    """Saved is accepted; ``result: failed`` in a 200 is a refusal; a search is a read."""
    import app.adapters.opnsense.client as opn_client
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    answers = iter(
        [
            {"result": "saved", "uuid": "u1"},
            {"result": "failed", "validations": {"alias.name": "taken"}},
            {"rows": [], "total": 0},
        ]
    )
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    client = adapter._api
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=next(answers))),
    )

    with counting_device_writes() as ledger:
        await client._request("POST", "/api/firewall/alias/addItem", data={}, force=True)
        with pytest.raises(AdapterError):
            await client._request("POST", "/api/firewall/alias/addItem", data={}, force=True)
        await client._request("POST", "/api/firewall/alias/searchItem", data={})

    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 1, 0)
    assert json.dumps({"left": list(answers)}) == '{"left": []}'


# ── ─────────────────────────────────────────────────────────────────


def _opnsense(monkeypatch, answer) -> Any:
    import app.adapters.opnsense.client as opn_client
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(answer)
    )
    return client


async def test_an_opnsense_connection_closed_after_a_write_left_is_unknown(monkeypatch) -> None:
    def closed(_request: httpx.Request) -> httpx.Response:
        raise httpx.CloseError("connection closed")

    client = _opnsense(monkeypatch, closed)

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterUnreadableWriteError, match="may have been made"):
            await client._request("POST", "/api/firewall/alias/addItem", data={}, force=True)
    with pytest.raises(AdapterConnectionError) as read:
        await client._request("POST", "/api/firewall/alias/searchItem", data={})

    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    assert not isinstance(read.value, AdapterUnreadableWriteError)


@pytest.mark.parametrize(
    ("answer", "counted"),
    [
        ({"status": "failed"}, (0, 1, 0)),
        ({"status": " Failed "}, (0, 1, 0)),
        ({"status": "pending"}, (1, 0, 0)),
        ({"status": "ok"}, (1, 0, 0)),
    ],
    ids=["failed", "failed-spaced", "pending", "ok"],
)
async def test_a_reload_opnsense_refused_is_counted_refused(monkeypatch, answer, counted) -> None:
    """``{"status": "failed"}`` under HTTP 200 was
    counted accepted before the reload's answer was read, so a refused standalone
    reload (opnsense.dhcp.kea_apply) asked for a check. An unclear answer may have
    applied and stays counted."""
    client = _opnsense(monkeypatch, lambda _r: httpx.Response(200, json=answer))

    with counting_device_writes() as ledger:
        if answer["status"] == "ok":
            await client.apply_kea_changes(force=True)
        else:
            with pytest.raises(AdapterError):
                await client.apply_kea_changes(force=True)

    assert (ledger.accepted, ledger.refused, ledger.lost) == counted


async def test_a_refused_ids_reload_is_still_not_applied(monkeypatch) -> None:
    """an IDS rule edit tells a stopped Suricata apart
    by NotAppliedError; the request path's refusal raised a plain API error first."""
    from app.adapters.opnsense.client import NotAppliedError

    client = _opnsense(monkeypatch, lambda _r: httpx.Response(200, json={"status": "failed"}))

    with (
        counting_device_writes() as ledger,
        pytest.raises(NotAppliedError, match="changed the IDS rules but could not reload"),
    ):
        await client.reload_ids_rules(force=True)
    with pytest.raises(NotAppliedError, match="saved the IDS settings but could not apply"):
        await client.apply_ids_changes(force=True)

    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 1, 0)


async def test_a_status_failed_read_is_not_refused_by_the_write_rule(monkeypatch) -> None:
    client = _opnsense(monkeypatch, lambda _r: httpx.Response(200, json={"status": "failed"}))

    assert await client._request("GET", "/api/ipsec/service/status") == {"status": "failed"}


@pytest.mark.parametrize("body", [[], None, "no"], ids=["list", "null", "text"])
async def test_an_opnsense_refusal_whose_body_is_not_an_object_is_a_refusal(
    monkeypatch, body
) -> None:
    client = _opnsense(monkeypatch, lambda _r: httpx.Response(400, json=body))

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterError):
            await client._request("POST", "/api/firewall/alias/addItem", data={}, force=True)

    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 1, 0)


async def test_an_openwrt_reply_that_breaks_the_decoder_leaves_a_write_unknown() -> None:
    """A reply nested too deep for the JSON decoder (RecursionError): the write was
    sent and its answer cannot be read."""
    from unittest.mock import AsyncMock

    from app.adapters.apply_context import apply_window
    from app.adapters.openwrt.client import OpenWRTClient

    client = OpenWRTClient(host="192.0.2.1", username="root", password="x", port=80)
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    deep = "[" * 100_000 + "]" * 100_000
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text=deep)),
    )
    try:
        with apply_window(), counting_device_writes() as ledger:
            with pytest.raises(AdapterUnreadableWriteError, match="may have been made"):
                await client.call("uci", "set", {"config": "network"})
        with pytest.raises(AdapterConnectionError) as read:
            await client.call("uci", "get", {"config": "network"})
    finally:
        await client._client.aclose()

    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    assert not isinstance(read.value, AdapterUnreadableWriteError)


# ── ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("answer", "counted"),
    [
        pytest.param(httpx.Response(204), "lost", id="empty 204"),
        pytest.param(httpx.Response(202), "lost", id="empty 202"),
        pytest.param(httpx.Response(302, headers={"location": "/"}), "lost", id="redirect"),
        pytest.param(httpx.Response(200, content=b""), "refused", id="no such action (empty 200)"),
    ],
)
async def test_only_an_empty_opnsense_200_is_the_missing_action(
    monkeypatch, answer, counted
) -> None:
    """OPNsense answers an action it lacks with an empty 200. Another empty answer,
    or a redirect, to a write says nothing about it: it may have been made."""
    from app.adapters.opnsense.client import OPNsenseAPIError
    from app.services.adapter_staging import outcome_is_unknown

    client = _opnsense(monkeypatch, lambda _r: answer)

    with counting_device_writes() as ledger:
        with pytest.raises(OPNsenseAPIError) as wrote:
            await client._request("POST", "/api/wireguard/server/delServer/x", data={}, force=True)

    assert outcome_is_unknown(wrote.value) is (counted == "lost")
    assert (ledger.refused, ledger.lost) == ((1, 0) if counted == "refused" else (0, 1))


async def test_an_opnsense_read_answered_with_a_redirect_is_no_answer(monkeypatch) -> None:
    from app.adapters.opnsense.client import OPNsenseAPIError
    from app.services.adapter_staging import outcome_is_unknown

    client = _opnsense(monkeypatch, lambda _r: httpx.Response(302, headers={"location": "/"}))

    with pytest.raises(OPNsenseAPIError) as read:
        await client._request("GET", "/api/wireguard/server/searchServer")

    assert not outcome_is_unknown(read.value)


def _pfsense(monkeypatch, answer) -> Any:
    import app.adapters.pfsense.client as pf_client

    monkeypatch.setattr(pf_client, "_is_adapter_read_only", lambda: False)
    client = pf_client.PfSenseClient("192.0.2.1", api_key="fixture-key")
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(answer)
    )
    return client


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(httpx.Response(302, headers={"location": "/"}), id="redirect"),
        pytest.param(httpx.Response(304), id="not modified"),
        pytest.param(httpx.Response(200, content=b""), id="empty 200"),
        pytest.param(httpx.Response(204), id="empty 204"),
        pytest.param(httpx.Response(200, json={}), id="an empty object"),
        pytest.param(httpx.Response(200, content=b"null"), id="null"),
        pytest.param(httpx.Response(200, json=[]), id="a list"),
        pytest.param(httpx.Response(200, json={"data": {}}), id="data without a verdict"),
        pytest.param(
            httpx.Response(200, json={"code": "x", "status": "maybe", "data": {}}),
            id="a verdict that is not one",
        ),
    ],
)
async def test_a_pfsense_write_without_an_acknowledgement_is_unknown(monkeypatch, answer) -> None:
    """pfREST answers every write with its envelope. A redirect (the client follows
    none) or an empty answer to the WireGuard apply does not say it was made."""
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense(monkeypatch, lambda _r: answer)

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterOutcomeUnknownError, match="may have been made") as wrote:
            await client.apply_wireguard_changes(force=True)

    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


@pytest.mark.parametrize(
    "envelope",
    [{"code": 200, "status": "ok"}, {"status": "ok"}, {"code": 200}],
    ids=["code and status", "status", "code"],
)
async def test_a_pfsense_acknowledgement_without_data_is_one(monkeypatch, envelope) -> None:
    client = _pfsense(monkeypatch, lambda _r: httpx.Response(200, json=envelope))

    with counting_device_writes() as ledger:
        await client.apply_wireguard_changes(force=True)

    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 0, 0)


async def test_a_pfsense_read_answered_with_a_redirect_is_no_answer(monkeypatch) -> None:
    from app.adapters.pfsense.client import PfSenseAPIError

    client = _pfsense(monkeypatch, lambda _r: httpx.Response(302, headers={"location": "/"}))

    with pytest.raises(PfSenseAPIError) as read:
        await client.get("/system/version")

    assert not isinstance(read.value, AdapterUnreadableWriteError)


async def test_a_unifi_write_answered_401_is_unknown(monkeypatch) -> None:
    """UniFi never re-sends a write answered 401/403 because it may have been made:
    the ledger agrees, so a change group does not undo its other side for it."""
    from app.adapters.unifi import client as unifi_client
    from app.services.adapter_staging import outcome_is_unknown

    from .test_unifi_client import _make_client, _ok_response

    monkeypatch.setattr(unifi_client, "_is_adapter_read_only", lambda: False)
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    client._client.request = AsyncMock(  # type: ignore[method-assign]
        return_value=_ok_response({"meta": {"rc": "error"}}, status=401)
    )
    client._client.post = AsyncMock(  # type: ignore[method-assign]
        return_value=_ok_response({"meta": {"rc": "ok"}, "data": []}, status=200)
    )

    with counting_device_writes() as ledger:
        with pytest.raises(unifi_client.UniFiAuthError) as wrote:
            await client._request("POST", "/rest/networkconf", json={"name": "x"})

    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    assert client._client.request.await_count == 1


# ── ────────────────────────────────────────────────────────────────


def _as_built(monkeypatch, module, answer) -> list[httpx.Request]:
    """The client as production builds it (``build_async_client`` with the client's own
    options, redirects followed where it asks for that), over a mock transport."""
    sent: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return answer(request)

    def _build(**kw: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=kw["base_url"],
            auth=kw.get("auth"),
            headers=kw.get("headers"),
            follow_redirects=kw.get("follow_redirects", False),
            transport=httpx.MockTransport(_handler),
        )

    monkeypatch.setattr(module, "build_async_client", _build)
    return sent


_REDIRECTS = [301, 302, 303, 307, 308]


def _redirect(code: int):
    def answer(request: httpx.Request) -> httpx.Response:
        if code in (307, 308):  # "send it again, here"
            return httpx.Response(code, headers={"location": str(request.url)})
        if request.method == "GET" and request.url.path == "/elsewhere":
            return httpx.Response(404, json={"message": "not found"})
        return httpx.Response(code, headers={"location": "/elsewhere"})

    return answer


@pytest.mark.parametrize("code", _REDIRECTS)
async def test_an_opnsense_write_redirected_is_sent_once_and_unknown(monkeypatch, code) -> None:
    """The production client follows redirects. A write does not: followed, a 302
    ended in another page's 404 (a refusal) and a 307 sent the write again."""
    import app.adapters.opnsense.client as opn_client
    from app.adapters.opnsense.adapter import OPNsenseAdapter
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    sent = _as_built(monkeypatch, opn_client, _redirect(code))
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterError) as wrote:
            await client._request("POST", "/api/firewall/alias/addItem", data={}, force=True)

    assert [r.method for r in sent] == ["POST"]
    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


@pytest.mark.parametrize("code", _REDIRECTS)
async def test_a_routeros_write_redirected_is_sent_once_and_unknown(monkeypatch, code) -> None:
    import app.adapters.mikrotik.client as mt_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    sent = _as_built(monkeypatch, mt_client, _redirect(code))
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterError) as wrote:
            await client._request("PUT", "/interface/wireguard", data={"name": "w"}, force=True)

    assert [r.method for r in sent] == ["PUT"]
    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


async def test_a_routeros_read_redirected_is_no_answer(monkeypatch) -> None:
    import app.adapters.mikrotik.client as mt_client
    from app.services.adapter_staging import outcome_is_unknown

    def _moved(request: httpx.Request) -> httpx.Response:
        return (
            httpx.Response(302, headers={"location": "/x"})
            if request.url.path != "/x"
            else (httpx.Response(200, text="<html>login</html>"))
        )

    _as_built(monkeypatch, mt_client, _moved)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )

    with pytest.raises(Exception) as read:
        await client._request("GET", "/interface/wireguard")

    assert not outcome_is_unknown(read.value)


async def test_an_openwrt_write_answered_with_a_redirect_is_unknown() -> None:
    from app.adapters.apply_context import apply_window
    from app.adapters.openwrt.client import OpenWRTClient
    from app.services.adapter_staging import outcome_is_unknown

    client = OpenWRTClient(host="192.0.2.1", username="root", password="x", port=80)
    client._ensure_session = AsyncMock()  # type: ignore[method-assign]
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(302, headers={"location": "/cgi-bin/luci"})
        ),
    )
    try:
        with apply_window(), counting_device_writes() as ledger:
            with pytest.raises(AdapterError) as wrote:
                await client.call("uci", "set", {"config": "network"})
    finally:
        await client._client.aclose()

    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


async def test_a_unifi_write_whose_session_cannot_be_renewed_is_unknown(monkeypatch) -> None:
    """The write was answered 401 and logging in again failed too: the write may still
    have been made, so it is not counted refused."""
    from app.adapters.unifi import client as unifi_client
    from app.services.adapter_staging import outcome_is_unknown

    from .test_unifi_client import _make_client, _ok_response

    monkeypatch.setattr(unifi_client, "_is_adapter_read_only", lambda: False)
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    client._client.request = AsyncMock(  # type: ignore[method-assign]
        return_value=_ok_response({"meta": {"rc": "error"}}, status=401)
    )
    client._client.post = AsyncMock(  # type: ignore[method-assign]
        return_value=_ok_response({"meta": {"rc": "error"}}, status=401)
    )

    with counting_device_writes() as ledger:
        with pytest.raises(unifi_client.UniFiAuthError) as wrote:
            await client._request("POST", "/rest/networkconf", json={"name": "x"})

    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    assert client._client.request.await_count == 1


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308, 101])
async def test_a_unifi_write_answered_with_a_redirect_is_unknown(monkeypatch, code) -> None:
    """The UniFi client follows no redirect; an empty 302 to a write was read as
    success and counted made."""
    from app.adapters.unifi import client as unifi_client
    from app.services.adapter_staging import outcome_is_unknown

    from .test_unifi_client import _make_client, _ok_response

    monkeypatch.setattr(unifi_client, "_is_adapter_read_only", lambda: False)
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    answer = _ok_response({}, status=code)
    answer.content = b""
    client._client.request = AsyncMock(return_value=answer)  # type: ignore[method-assign]

    with counting_device_writes() as ledger:
        with pytest.raises(unifi_client.UniFiAPIError) as wrote:
            await client._request("POST", "/rest/networkconf", json={"name": "x"})

    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    assert client._client.request.await_count == 1


@pytest.mark.parametrize(("code", "unknown"), [(408, True), (429, False), (503, True)])
async def test_a_unifi_write_answered_with_a_timeout_is_unknown(monkeypatch, code, unknown) -> None:
    """A write answered 408 was recorded as refused, though a proxy in front of the
    controller can give up on a request the controller went on to carry out. 429 is a
    refusal; a 5xx was unknown already."""
    from app.adapters.unifi import client as unifi_client
    from app.services.adapter_staging import outcome_is_unknown

    from .test_unifi_client import _make_client, _ok_response

    monkeypatch.setattr(unifi_client, "_is_adapter_read_only", lambda: False)
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    client._client.request = AsyncMock(  # type: ignore[method-assign]
        return_value=_ok_response({"meta": {"rc": "error", "msg": "timeout"}}, status=code)
    )

    with counting_device_writes() as ledger:
        with pytest.raises(unifi_client.UniFiAPIError) as wrote:
            await client._request("POST", "/rest/networkconf", json={"name": "x"})

    assert outcome_is_unknown(wrote.value) is unknown
    expected = (0, 0, 1) if unknown else (0, 1, 0)
    assert (ledger.accepted, ledger.refused, ledger.lost) == expected
    assert client._client.request.await_count == 1


async def test_a_unifi_read_answered_with_a_redirect_is_no_answer(monkeypatch) -> None:
    from app.adapters.unifi import client as unifi_client
    from app.services.adapter_staging import outcome_is_unknown

    from .test_unifi_client import _make_client, _ok_response

    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    answer = _ok_response({}, status=302)
    answer.content = b""
    client._client.request = AsyncMock(return_value=answer)  # type: ignore[method-assign]

    with pytest.raises(unifi_client.UniFiAPIError) as read:
        await client._request("GET", "/stat/device")

    assert not outcome_is_unknown(read.value)


# ── gate 10, ───────────────────────────────────────────────────────


@pytest.mark.parametrize("write", [False, True], ids=["a listing", "a write"])
async def test_an_opnsense_partial_answer_is_not_a_whole_one(monkeypatch, write: bool) -> None:
    """OPNsense's client took HTTP 206 (part of the
    answer) for a whole one: a removal could read a side left out as gone, and a write
    so answered counted as made."""
    from app.adapters.opnsense.client import OPNsenseAPIError
    from app.services.adapter_staging import outcome_is_unknown

    client = _opnsense(
        monkeypatch,
        lambda _r: httpx.Response(206, json={"rows": [], "total": 0, "result": "deleted"}),
    )

    if write:
        with counting_device_writes() as ledger:
            with pytest.raises(OPNsenseAPIError, match="HTTP 206") as answered:
                await client._request(
                    "POST", "/api/wireguard/server/delServer/x", data={}, force=True
                )
        assert outcome_is_unknown(answered.value)
        assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    else:
        with pytest.raises(OPNsenseAPIError, match="HTTP 206") as answered:
            await client._request("GET", "/api/wireguard/service/show")
        assert not outcome_is_unknown(answered.value)


@pytest.mark.parametrize("write", [False, True], ids=["a list", "a write"])
async def test_a_routeros_partial_answer_is_not_a_whole_one(monkeypatch, write: bool) -> None:
    """the same in RouterOS's client."""
    import app.adapters.mikrotik.client as mt_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    _as_built(
        monkeypatch, mt_client, lambda _r: httpx.Response(206, json=[{".id": "*1", "name": "w"}])
    )
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )

    if write:
        with counting_device_writes() as ledger:
            with pytest.raises(AdapterError, match="HTTP 206") as answered:
                await client._request("PUT", "/interface/wireguard", data={"name": "w"}, force=True)
        assert outcome_is_unknown(answered.value)
        assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    else:
        with pytest.raises(AdapterError, match="HTTP 206") as answered:
            await client._request("GET", "/interface/wireguard")
        assert not outcome_is_unknown(answered.value)


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(lambda: httpx.Response(201), id="an empty 201"),
        pytest.param(lambda: httpx.Response(200, json={}), id="an empty row"),
        pytest.param(lambda: httpx.Response(200, json={"name": "w"}), id="a row without its id"),
        pytest.param(lambda: httpx.Response(200, json=[]), id="a list"),
        # a blank id, two ids.
        pytest.param(lambda: httpx.Response(200, json={"ret": " "}), id="a blank ret"),
        pytest.param(lambda: httpx.Response(200, json={".id": "*A", "ret": "*B"}), id="two ids"),
        pytest.param(lambda: httpx.Response(200, json={".id": " *A"}), id="an id with space"),
    ],
)
async def test_a_routeros_add_answered_without_its_row_is_unknown(monkeypatch, answer) -> None:
    """an add (PUT) answered without the row it made was
    returned as ``{}``, counted accepted, and a create that returns the client's answer
    was recorded applied. It may have been made: unknown, sent once."""
    import app.adapters.mikrotik.client as mt_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    sent = _as_built(monkeypatch, mt_client, lambda _request: answer())
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterError) as wrote:
            await client._request(
                "PUT", "/ip/firewall/address-list", data={"list": "x"}, force=True
            )

    assert [r.method for r in sent] == ["PUT"]
    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


async def test_a_routeros_add_answered_with_its_row_is_made(monkeypatch) -> None:
    """The row RouterOS answers an add with (``.id``; ``ret`` before 7.6) is its
    acknowledgement."""
    import app.adapters.mikrotik.client as mt_client

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    answers = iter([{".id": "*9", "list": "x"}, {"ret": "*A"}])
    _as_built(monkeypatch, mt_client, lambda _r: httpx.Response(201, json=next(answers)))
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )

    with counting_device_writes() as ledger:
        assert (await client._request("PUT", "/ip/pool", data={}, force=True))[".id"] == "*9"
        assert (await client._request("PUT", "/ip/pool", data={}, force=True))["ret"] == "*A"

    assert (ledger.accepted, ledger.refused, ledger.lost) == (2, 0, 0)


@pytest.mark.parametrize("code", [202, 203, 205, 206])
@pytest.mark.parametrize("body", [b"", b'{"meta": {"rc": "ok"}, "data": []}'])
async def test_a_unifi_write_accepted_but_not_finished_is_unknown(monkeypatch, code, body) -> None:
    """an empty 202 to a write was read as an ok envelope,
    and the controller may still fail the change it accepted."""
    from app.adapters.unifi import client as unifi_client
    from app.services.adapter_staging import outcome_is_unknown

    from .test_unifi_client import _make_client, _ok_response

    monkeypatch.setattr(unifi_client, "_is_adapter_read_only", lambda: False)
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    answer = _ok_response({"meta": {"rc": "ok"}, "data": []}, status=code)
    answer.content = body
    client._client.request = AsyncMock(return_value=answer)  # type: ignore[method-assign]

    with counting_device_writes() as ledger:
        with pytest.raises(unifi_client.UniFiAPIError) as wrote:
            await client._request("POST", "/rest/networkconf", json={"name": "x"})

    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    assert client._client.request.await_count == 1


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(
            lambda key: httpx.Response(
                500, json={"errorTitle": "Error", "errorMessage": f"invalid key {key}"}
            ),
            id="a refusal quoting the key",
        ),
        pytest.param(
            lambda key: httpx.Response(
                200,
                json={"result": "failed", "validations": {"server.privkey": f"bad {key}"}},
            ),
            id="a validation quoting the key",
        ),
    ],
)
async def test_an_opnsense_refusal_never_carries_a_secret_it_was_sent(monkeypatch, answer) -> None:
    """OPNsense's own refusal text went as it came
    into logs, the change's reason, its event and the reply; one that quotes the
    private key it was sent carried the key."""
    from app.adapters.exceptions import AdapterError

    key = "kZ1privateKEYvalue+/abc="
    client = _opnsense(monkeypatch, lambda _r: answer(key))

    with pytest.raises(AdapterError) as refused:
        await client._request(
            "POST", "/api/wireguard/server/addServer", {"server": {"privkey": key, "name": "s"}}
        )

    shown = f"{refused.value} {refused.value.message} {refused.value.args}"
    assert key not in shown and "***" in shown


async def test_an_opnsense_answer_never_carries_a_short_secret_it_was_sent(monkeypatch) -> None:
    """a secret under 4 characters was let
    through. A refusal quoting one is not shown at all; an answer quoting a longer one
    comes back with it masked."""
    from app.adapters.exceptions import AdapterError

    short = "x7"
    client = _opnsense(
        monkeypatch,
        lambda _r: httpx.Response(
            500, json={"errorTitle": "Error", "errorMessage": f"invalid psk {short}"}
        ),
    )
    with pytest.raises(AdapterError) as refused:
        await client._request(
            "POST", "/api/wireguard/client/addClient", {"client": {"psk": short, "name": "p"}}
        )
    shown = f"{refused.value} {refused.value.message} {refused.value.args}"
    assert "invalid psk" not in shown and "quotes a secret" in shown

    key = "kZ1privateKEYvalue+/abcWireGuardKeyOf44Ch4r="
    echo = _opnsense(
        monkeypatch,
        lambda _r: httpx.Response(200, json={"result": "saved", "uuid": "u1", "echo": key}),
    )
    answer = await echo._request(
        "POST", "/api/wireguard/server/addServer", {"server": {"privkey": key, "name": "s"}}
    )
    assert answer["uuid"] == "u1" and key not in repr(answer)


@pytest.mark.parametrize("status", [200, 500], ids=["answer", "error"])
async def test_an_opnsense_answer_never_carries_the_clients_own_api_secret(
    monkeypatch, status
) -> None:
    """the API secret goes in the Basic Auth
    header, not the body, so an answer or error that quoted it was kept as it came.
    It is masked in both, on a read as on a write."""
    import app.adapters.opnsense.client as opn_client
    from app.adapters.exceptions import AdapterError
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    own = "q8Zk3PlongGeneratedApiSecretFromOPNsense+/w2Ne9"
    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password=own)._api
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                status,
                json={"errorTitle": "Error", "errorMessage": f"auth {own} seen"}
                if status == 500
                else {"result": "saved", "uuid": "u1", "note": f"auth {own} seen"},
            )
        ),
    )

    for method, path, body in (
        ("GET", "/api/core/firmware/status", None),
        ("POST", "/api/firewall/alias/addItem", {"alias": {"name": "a"}}),
    ):
        try:
            answer = await client._request(method, path, body, force=method == "POST")
        except AdapterError as exc:
            shown = f"{exc} {exc.message} {exc.args} {getattr(exc, 'response', '')}"
        else:
            shown = repr(answer)
        assert own not in shown, (method, shown)


@pytest.mark.parametrize("status", [200, 400], ids=["answer", "error"])
async def test_a_pfsense_answer_never_carries_a_key_the_request_sent(monkeypatch, status) -> None:
    """a tunnel's private key is opened just
    before the push, and a pfSense error that quoted it went into the adapter's log,
    as the error text masks only a word that looks like a secret's name. Every value
    the request sent under a secret's name is masked in its error and its answer, and
    so is the client's own API key."""
    from app.adapters.exceptions import AdapterError

    key = "aGVsbG9Xb3JsZFByaXZhdGVLZXlCYXNlNjQrLz0x"
    own = "fixture-key-0123456789abcdef0123456789abcdef"
    body = (
        {"code": 200, "status": "ok", "data": {"id": 3, "note": f"took {key} as {own}"}}
        if status == 200
        else {"code": 400, "status": "bad request", "message": f"invalid value {key} for {own}"}
    )
    client = _pfsense(monkeypatch, lambda _r: httpx.Response(status, json=body))
    client.api_key = own

    try:
        answer = await client._request(
            "POST", "/vpn/wireguard/tunnel", {"privatekey": key, "name": "t"}, force=True
        )
    except AdapterError as exc:
        shown = f"{exc} {exc.message} {exc.args} {getattr(exc, 'response', '')}"
    else:
        shown = repr(answer)
    assert key not in shown and own not in shown, shown


async def test_a_pfsense_listing_keeps_a_name_a_short_password_is_part_of(monkeypatch) -> None:
    """the Basic password is part of a name the
    distribution made; masked out of the listing, the alias read as gone and a removal
    deleted nothing and said done. A name holds 31 characters at most: an answer is
    masked only by a longer secret, an error by any."""
    from app.adapters.exceptions import AdapterError

    password = "FreeSdn_VLAN1234"
    listing = {"code": 200, "status": "ok", "data": [{"id": 4, "name": "FreeSdn_VLAN1234_net"}]}
    client = _pfsense(monkeypatch, lambda _r: httpx.Response(200, json=listing))
    client._password = password

    answer = await client._request("GET", "/firewall/aliases")

    assert answer[0]["name"] == "FreeSdn_VLAN1234_net"

    refusal = {"code": 400, "status": "bad request", "message": f"login {password} refused"}
    client = _pfsense(monkeypatch, lambda _r: httpx.Response(400, json=refusal))
    client._password = password
    with pytest.raises(AdapterError) as refused:
        await client._request("POST", "/firewall/alias", {"name": "a"}, force=True)
    assert password not in f"{refused.value} {refused.value.message} {refused.value.args}"


async def test_a_read_that_failed_before_any_write_leaves_nothing_unknown() -> None:
    """12-17 evening logic review (Medium): Omada reads the object a whole PATCH is
    merged onto first, and a read that timed out made the change one whose outcome was
    left unknown though nothing was sent. A read after a write the device took, or
    outside a staged apply, is as it was."""
    from app.services.adapter_staging import outcome_is_unknown

    def _timed_out(*_a: Any, **_kw: Any) -> Any:
        raise httpx.ReadTimeout("no answer")  # a new one each time, as a request's is

    send = _wrapped("app.adapters.omada.client", "OmadaApiClient")._request
    sent = AsyncMock(side_effect=_timed_out)
    client = SimpleNamespace(_request_uncounted=sent)
    path = "/sites/s1/setting/wlans/w1"

    with pytest.raises(httpx.ReadTimeout) as outside:
        await send(client, "GET", path)
    with counting_device_writes() as ledger:
        with pytest.raises(httpx.ReadTimeout) as before:
            await send(client, "GET", path)
        sent.side_effect = AdapterError("no", adapter_id="test")
        with pytest.raises(AdapterError):
            await send(client, "PATCH", path, json_data={"name": "g"})
        sent.side_effect = _timed_out
        with pytest.raises(httpx.ReadTimeout) as after_a_refusal:
            await send(client, "GET", path)
        sent.side_effect = None
        await send(client, "PATCH", path, json_data={"name": "g"})
        sent.side_effect = _timed_out
        with pytest.raises(httpx.ReadTimeout) as after_a_write:
            await send(client, "GET", path)

    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 1, 0)
    assert not outcome_is_unknown(before.value)
    assert not outcome_is_unknown(after_a_refusal.value)
    assert outcome_is_unknown(after_a_write.value)
    assert outcome_is_unknown(outside.value)


def _mikrotik(monkeypatch, answer) -> Any:
    import app.adapters.mikrotik.client as ros_client

    monkeypatch.setattr(ros_client, "_is_adapter_read_only", lambda: False)
    client = ros_client.MikroTikClient("192.0.2.1", "u", "p")
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(answer)
    )
    return client


@pytest.mark.parametrize(
    ("made", "method", "path", "write", "done"),
    [
        (
            _opnsense,
            "GET",
            "/api/core/backup/backups/this",
            "/api/firewall/filter/addRule",
            {"result": "saved", "uuid": "u1"},
        ),
        (
            _opnsense,
            "POST",
            "/api/firewall/filter/searchRule",
            "/api/firewall/filter/apply",
            {"status": "OK\n\n"},
        ),
        # Asks the mirror for news: not a read, for all that its name says.
        (
            _opnsense,
            "GET",
            "/api/firewall/alias/getItem",
            "/api/core/firmware/check",
            {"status": "ok", "msg_uuid": "u1"},
        ),
        (
            _pfsense,
            "GET",
            "/firewall/rules",
            "/firewall/apply",
            {"status": "ok", "code": 200, "data": {}},
        ),
        (_mikrotik, "GET", "/ip/address", "/ip/address/set", []),
        (_mikrotik, "POST", "/ip/route/print", "/ip/route/remove", []),
    ],
)
async def test_a_firewall_s_read_that_was_lost_before_any_write_leaves_nothing_unknown(
    monkeypatch, made: Any, method: str, path: str, write: str, done: Any
) -> None:
    """E1148: OPNsense, pfSense and MikroTik did not mark their reads, so a change whose
    first read was lost was recorded as one that the device may have taken. It still is
    once a write was taken or lost, also a write that is sent as a read is."""
    from app.services.adapter_staging import outcome_is_unknown

    answers: list[httpx.Response] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(write) and answers:
            return answers.pop()
        raise httpx.ReadTimeout("no answer", request=request)

    client = made(monkeypatch, answer)

    async def read() -> bool:
        """Whether the lost read leaves the change unknown."""
        with pytest.raises(AdapterError) as lost:
            await client._request(method, path)
        return outcome_is_unknown(lost.value)

    async def wrote() -> None:
        await client._request("POST", write, {"x": "1"}, force=True)

    assert await read(), "outside a staged apply nobody knows what was sent before"
    with counting_device_writes() as ledger:
        assert not await read()
        answers.append(httpx.Response(400, json={"error": 400, "message": "no"}))
        with pytest.raises(AdapterError):
            await wrote()
        assert not await read(), "the device took nothing"
        answers.append(httpx.Response(200, json=done))
        await wrote()
        assert await read()
    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 1, 0)
    with counting_device_writes() as ledger:
        with pytest.raises(AdapterError) as sent:
            await wrote()
        assert outcome_is_unknown(sent.value) and await read()
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


async def test_a_read_failing_inside_a_counted_write_is_the_writes() -> None:
    from app.adapters.apply_context import count_device_read
    from app.services.adapter_staging import outcome_is_unknown

    async def _write_that_reads() -> Any:
        return await count_device_read(_lost())

    with counting_device_writes() as ledger:
        with pytest.raises(httpx.ReadTimeout) as raised:
            await count_device_write(_write_that_reads())

    assert ledger.lost == 1
    assert outcome_is_unknown(raised.value)


async def test_a_unifi_read_that_failed_before_any_write_leaves_nothing_unknown() -> None:
    from app.services.adapter_staging import outcome_is_unknown

    def _timed_out(*_a: Any, **_kw: Any) -> Any:
        raise httpx.ReadTimeout("no answer")

    send = _wrapped("app.adapters.unifi.client", "UniFiClient")._request
    client = SimpleNamespace(_request_uncounted=AsyncMock(side_effect=_timed_out))
    with counting_device_writes():
        with pytest.raises(httpx.ReadTimeout) as raised:
            await send(client, "GET", "/rest/networkconf")

    assert not outcome_is_unknown(raised.value)


async def test_a_write_answered_as_refused_counts_refused_not_accepted() -> None:
    """OPNsense answers a backup it does not have 200 with status not_found: counted as
    accepted, the refusal was answered as a change whose outcome is unknown (CI,
    12-18)."""

    async def _answer() -> dict[str, str]:
        return {"status": "not_found"}

    with counting_device_writes() as ledger:
        await count_device_write(_answer())
        answered_as_refused()
        assert (ledger.accepted, ledger.refused, ledger.took_any()) == (0, 1, False)
        # Only a write it counted is moved: a second call changes nothing.
        answered_as_refused()
        assert (ledger.accepted, ledger.refused) == (0, 1)

    # Outside a staged apply it does nothing.
    answered_as_refused()


async def test_a_login_that_failed_before_any_write_leaves_nothing_unknown() -> None:
    """SORT row 106: an OpenWrt session renewal whose login timed out, in a staged
    apply that had sent no write, left the change unknown though the write never left
    (every OpenWrt write goes through ``call``, counted). After a write the device
    took, it is unknown as before, and so it is outside a staged apply."""
    import time

    from app.adapters.apply_context import apply_window
    from app.adapters.openwrt.client import OpenWRTClient
    from app.services.adapter_staging import outcome_is_unknown

    def _timed_out(*_a: Any, **_kw: Any) -> Any:
        raise httpx.ReadTimeout("login")  # a new one each time, as a request's is

    client = OpenWRTClient(host="192.0.2.1", username="root", password="x", port=80)
    sent = AsyncMock(side_effect=_timed_out)
    client._raw_call = sent  # type: ignore[method-assign]
    expired = time.monotonic() - client.SESSION_TTL - 1
    with apply_window():
        client._session_time = expired
        with pytest.raises(AdapterConnectionError) as outside:
            await client.call("uci", "set", {"config": "network"})
        with counting_device_writes() as ledger:
            client._session_time = expired
            with pytest.raises(AdapterConnectionError) as before:
                await client.call("uci", "set", {"config": "network"})
            await count_device_write(_answer())  # a write the device took
            client._session_time = expired
            with pytest.raises(AdapterConnectionError) as after_a_write:
                await client.call("uci", "set", {"config": "network"})

    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 0, 0)
    assert [c.args[:2] for c in sent.await_args_list] == [("session", "login")] * 3
    assert not outcome_is_unknown(before.value)
    assert outcome_is_unknown(after_a_write.value)
    assert outcome_is_unknown(outside.value)


async def test_a_unifi_login_that_failed_before_any_write_leaves_nothing_unknown() -> None:
    """SORT row 106, UniFi: the adapter's connect logs in; a login that timed out in a
    staged apply that had sent no write left the change unknown. Every UniFi write goes
    through ``UniFiClient._request``, counted."""
    from app.adapters.unifi.adapter import UniFiAdapter
    from app.services.adapter_staging import outcome_is_unknown

    def _timed_out(*_a: Any, **_kw: Any) -> Any:
        raise _from(AdapterConnectionError("no answer", adapter_id="unifi"), httpx.ReadTimeout(""))

    adapter = UniFiAdapter(host="192.0.2.2", username="u", password="p")
    adapter._api = SimpleNamespace(login=AsyncMock(side_effect=_timed_out))  # type: ignore[assignment]
    with pytest.raises(AdapterConnectionError) as outside:
        await adapter.connect()
    with counting_device_writes():
        with pytest.raises(AdapterConnectionError) as before:
            await adapter.connect()
        await count_device_write(_answer())
        with pytest.raises(AdapterConnectionError) as after_a_write:
            await adapter.connect()

    assert not outcome_is_unknown(before.value)
    assert outcome_is_unknown(after_a_write.value)
    assert outcome_is_unknown(outside.value)
