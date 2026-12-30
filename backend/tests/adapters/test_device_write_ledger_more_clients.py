# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The write ledger counts the hypervisor, storage, camera and phone writes too (row 142).

Only the clients a change group reaches (OPNsense, pfSense, RouterOS, OpenWrt, Omada,
UniFi) counted their writes. A Proxmox, TrueNAS, Hikvision, ONVIF, Grandstream or
FreePBX write that the device took, or may have taken, left the staged apply's ledger
empty, and the staging chokepoint judged the change by the adapter's word alone: an
ONVIF preset save whose answer timed out, answered "Set preset failed", was recorded
failed, inviting a second save of a change the camera may have made.
"""

from __future__ import annotations

import importlib
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters.apply_context import (
    NOTHING_SENT_MARK,
    apply_window,
    count_device_write,
    counting_device_writes,
    write_refused,
)
from app.adapters.exceptions import AdapterError


def _cls(module: str, name: str) -> Any:
    return getattr(importlib.import_module(module), name)


# (module, class, counted entry, uncounted inner, extra attributes), a write, a read.
_CLIENTS = [
    pytest.param(
        ("app.adapters.proxmox.client", "ProxmoxClient", "_request", "_request_uncounted", {}),
        ("POST", "/nodes/pve/qemu/100/status/start"),
        ("GET", "/nodes"),
        id="proxmox",
    ),
    pytest.param(
        ("app.adapters.truenas.ws_client", "TrueNASWSClient", "_call", "_call_uncounted", {}),
        ("pool.dataset.create", [{"name": "tank/x"}]),
        ("pool.query", []),
        id="truenas",
    ),
    pytest.param(
        (
            "app.adapters.grandstream.client",
            "GrandstreamPhoneClient",
            "_request",
            "_request_uncounted",
            {},
        ),
        ("PUT", "/cgi-bin/config_update"),
        ("POST", "/cgi-bin/api-get_phone_status"),
        id="grandstream",
    ),
    pytest.param(
        (
            "app.adapters.freepbx.rest_client",
            "FreePBXRestClient",
            "_graphql",
            "_graphql_uncounted",
            {"_session": object(), "_ensure_oauth2_token": AsyncMock(return_value="t")},
        ),
        ("mutation{ doreload(input:{}){ status message } }",),
        ("{ fetchAsteriskDetails { version } }",),
        id="freepbx",
    ),
]


@pytest.mark.parametrize(("where", "write", "read"), _CLIENTS)
async def test_every_other_client_counts_its_writes(where, write, read) -> None:
    module, cls, entry, inner, extra = where
    sent = AsyncMock(return_value={})
    client = SimpleNamespace(**{inner: sent}, **extra)
    send = getattr(_cls(module, cls), entry)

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


@pytest.mark.parametrize(("where", "write", "read"), _CLIENTS)
async def test_a_read_that_fails_before_any_write_sent_nothing(where, write, read) -> None:
    """A read that timed out before the apply sent a write leaves nothing unknown."""
    module, cls, entry, inner, extra = where
    sent = AsyncMock(side_effect=httpx.ReadTimeout("slow read"))
    client = SimpleNamespace(**{inner: sent}, **extra)

    with counting_device_writes() as ledger, pytest.raises(httpx.ReadTimeout) as caught:
        await getattr(_cls(module, cls), entry)(client, *read)

    assert getattr(caught.value, NOTHING_SENT_MARK, False) is True
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 0)


# ── Proxmox, through its real request path ─────────────────────────────────


def _proxmox(handler: Any) -> Any:
    from app.adapters.proxmox.client import ProxmoxClient, ProxmoxClientConfig

    client = ProxmoxClient(ProxmoxClientConfig(host="192.0.2.1"))
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://pve.invalid"
    )
    client._authenticated = True
    return client


@pytest.mark.parametrize(
    ("answer", "counted"),
    [
        (httpx.Response(200, json={"data": "UPID:pve:1"}), (1, 0, 0)),
        (httpx.Response(400, json={"errors": {"vmid": "invalid"}}), (0, 1, 0)),
        (httpx.Response(500, text="proxy error"), (0, 0, 1)),
    ],
    ids=["made", "refused", "server-error"],
)
async def test_a_proxmox_write_is_counted_by_its_answer(answer, counted) -> None:
    client = _proxmox(lambda _request: answer)
    try:
        with apply_window(), counting_device_writes() as ledger:
            try:
                await client.post("/nodes/pve/qemu/100/status/start", force=True)
            except Exception:  # noqa: BLE001 - the ledger is what is checked
                pass
    finally:
        await client._http.aclose()
    assert (ledger.accepted, ledger.refused, ledger.lost) == counted


def test_a_proxmox_error_for_an_answer_it_read_is_a_refusal() -> None:
    from app.adapters.proxmox.client import ProxmoxApiError

    assert write_refused(ProxmoxApiError("API error 400: vmid", status_code=400)) is True


# ── zeep and requests (ONVIF) ──────────────────────────────────────────────


def test_a_soap_fault_is_the_cameras_refusal() -> None:
    from zeep.exceptions import Fault, TransportError

    assert write_refused(Fault("Sender not authorized")) is True
    assert write_refused(TransportError("forbidden", status_code=403)) is True
    assert write_refused(TransportError("bad gateway", status_code=502)) is False


def test_a_camera_that_could_not_be_reached_was_sent_nothing() -> None:
    import requests
    import urllib3
    from urllib3.exceptions import MaxRetryError, NewConnectionError

    pool = urllib3.HTTPConnectionPool("192.0.2.30", 80)
    refused = NewConnectionError(pool, "Connection refused")
    try:
        raise MaxRetryError(pool, "/onvif/device_service", refused) from refused
    except MaxRetryError as exc:
        error = requests.exceptions.ConnectionError(exc)
    assert write_refused(error) is True
    assert write_refused(requests.exceptions.ReadTimeout("no answer")) is False


class _Imaging:
    def __init__(self, raised: BaseException | None) -> None:
        self.raised = raised

    def create_type(self, name: str) -> SimpleNamespace:
        return SimpleNamespace()

    def SetImagingSettings(self, params: Any) -> None:  # noqa: N802 - ONVIF's name
        if self.raised is not None:
            raise self.raised


def _onvif(imaging: _Imaging) -> Any:
    from app.adapters.onvif.adapter import ONVIFAdapter

    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    adapter._connected = True
    adapter._cam = SimpleNamespace()
    adapter._imaging_service = imaging
    adapter._profiles = [
        SimpleNamespace(
            token="Profile_1",
            VideoSourceConfiguration=SimpleNamespace(
                token="VideoSourceToken", SourceToken="VideoSource_1"
            ),
        )
    ]
    return adapter


def _soap_fault() -> BaseException:
    from zeep.exceptions import Fault

    return Fault("ter:InvalidArgVal")


def _read_timeout() -> BaseException:
    import requests

    return requests.exceptions.ReadTimeout("no answer")


@pytest.mark.parametrize(
    ("raised", "counted"),
    [(None, (1, 0, 0)), (_soap_fault, (0, 1, 0)), (_read_timeout, (0, 0, 1))],
    ids=["made", "fault", "timed-out"],
)
async def test_an_onvif_write_the_adapter_answers_with_a_result_is_counted(raised, counted) -> None:
    """The adapter answers every failure "Failed to update image settings"; the ledger
    tells a camera that refused from one whose answer was lost."""
    adapter = _onvif(_Imaging(raised() if raised else None))
    with apply_window(), counting_device_writes() as ledger:
        await adapter.set_image_settings({"brightness": 40}, force=True)
    assert (ledger.accepted, ledger.refused, ledger.lost) == counted


# ── Hikvision, whose client answers a status instead of raising ────────────


class _Camera:
    def __init__(self, status: int | None) -> None:
        self.status = status
        self.sent: list[str] = []

    async def put(self, url: str, **kwargs: Any) -> httpx.Response:
        self.sent.append(url)
        if self.status is None:
            raise httpx.ReadTimeout("no answer")
        return httpx.Response(self.status, text="<ResponseStatus/>")


def _hikvision(camera: Any) -> Any:
    from app.adapters.hikvision.adapter import HikvisionAdapter

    adapter = HikvisionAdapter(host="192.0.2.21", username="admin", password="x", port=80)
    adapter._connected = True
    adapter._client = camera
    return adapter


@pytest.mark.parametrize(
    ("status", "counted"),
    [(200, (1, 0, 0)), (400, (0, 1, 0)), (500, (0, 0, 1)), (None, (0, 0, 1))],
    ids=["made", "refused", "server-error", "timed-out"],
)
async def test_a_hikvision_write_is_counted_by_the_cameras_status(status, counted) -> None:
    camera = _Camera(status)
    with apply_window(), counting_device_writes() as ledger:
        try:
            await _hikvision(camera)._http.put(
                "http://192.0.2.21/ISAPI/PTZCtrl/channels/1/presets/3", content="<PTZPreset/>"
            )
        except httpx.ReadTimeout:
            assert status is None
    assert camera.sent, "the write was not sent"
    assert (ledger.accepted, ledger.refused, ledger.lost) == counted


@pytest.mark.parametrize(
    ("code", "counted"),
    [(code, (0, 1) if code in "456" else (1, 0)) for code in "1234567"],
)
async def test_a_refusal_in_a_hikvision_answer_made_nothing(code, counted) -> None:
    """E1562: the camera refuses with HTTP 200 and says so in the body. Counted as a write it
    took, the change was recorded as one whose outcome is unknown."""
    body = f"<ResponseStatus><statusCode>{code}</statusCode></ResponseStatus>"

    async def sent(*_args: Any, **_kw: Any) -> Any:
        return SimpleNamespace(status_code=200, text=body)

    with apply_window(), counting_device_writes() as ledger:
        await _hikvision(SimpleNamespace(put=sent))._http.put("http://192.0.2.21/ISAPI/x")

    assert (ledger.accepted, ledger.refused) == counted


async def test_a_hikvision_recording_search_is_a_read() -> None:
    sent = AsyncMock(return_value=httpx.Response(200, text="<CMSearchResult/>"))
    adapter = _hikvision(SimpleNamespace(post=sent))
    with counting_device_writes() as ledger:
        await adapter._http.post("http://192.0.2.21/ISAPI/ContentMgmt/search", content="<x/>")
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 0)


# ── answers that say nothing was made ──────────────────────────────────────


@pytest.mark.parametrize(
    ("answer", "counted"),
    [({"response": "error"}, (0, 1, 0)), ("<html>saved?</html>", (1, 0, 0))],
    ids=["phone-said-no", "unread-answer"],
)
async def test_a_phone_config_save_is_judged_by_its_answer(answer, counted) -> None:
    from app.adapters.grandstream.client import GrandstreamPhoneClient

    phone = GrandstreamPhoneClient("192.0.2.40", "x")
    phone._request_uncounted = AsyncMock(return_value=answer)
    with apply_window(), counting_device_writes() as ledger:
        assert await phone.set_config({"P3": "Front desk"}) is False
    assert (ledger.accepted, ledger.refused, ledger.lost) == counted


async def test_a_freepbx_mutation_its_status_refused_made_nothing() -> None:
    from app.adapters.freepbx.exceptions import FreePBXApiError
    from app.adapters.freepbx.rest_client import FreePBXRestClient

    client = SimpleNamespace(
        _session=object(),
        _ensure_oauth2_token=AsyncMock(return_value="t"),
        _graphql_uncounted=AsyncMock(return_value={"doreload": {"status": False}}),
    )
    with counting_device_writes() as ledger:
        data = await FreePBXRestClient._graphql(client, "mutation{ doreload { status } }")
        with pytest.raises(FreePBXApiError):
            FreePBXRestClient._gql_write_result(client, data, "doreload")
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 1, 0)


async def test_a_freepbx_login_that_timed_out_sent_no_mutation() -> None:
    from app.adapters.freepbx.exceptions import FreePBXConnectionError
    from app.adapters.freepbx.rest_client import FreePBXRestClient

    login = FreePBXConnectionError("token request failed")
    login.__cause__ = TimeoutError()
    mutation = AsyncMock(return_value={})
    client = SimpleNamespace(
        _session=object(),
        _ensure_oauth2_token=AsyncMock(side_effect=login),
        _graphql_uncounted=mutation,
    )
    with counting_device_writes() as ledger, pytest.raises(FreePBXConnectionError) as caught:
        await FreePBXRestClient._graphql(client, "mutation{ doreload { status } }")
    assert getattr(caught.value, NOTHING_SENT_MARK, False) is True
    assert mutation.await_count == 0
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 0)


async def test_a_judged_answer_is_counted_as_judged() -> None:
    async def answer() -> int:
        return 0

    with counting_device_writes() as ledger:
        await count_device_write(answer(), lambda _a: "refused")
        await count_device_write(answer(), lambda _a: "lost")
        await count_device_write(answer(), lambda _a: "accepted")
        await count_device_write(answer())
    assert (ledger.accepted, ledger.refused, ledger.lost) == (2, 1, 1)
