# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device's host name is looked up when FreeSDN connects, not when the adapter is made.

E871: the constructor of every adapter asked the name server, in the event loop, so one that
does not answer held up every other request of the worker. The check itself stays: a name that
leads to FreeSDN's own host is refused at the connect, before anything is sent there.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
from typing import Any

import pytest
from fastapi.exceptions import RequestValidationError

from app.adapters.base import validate_host
from app.adapters.exceptions import AdapterConnectionError, AdapterError
from app.adapters.grandstream.client import GrandstreamConnectionError, GrandstreamPhoneClient
from app.adapters.registry import get_adapter_registry
from app.modules.hypervisor.schemas import RemoteMigrateRequest
from app.modules.voip.schemas import _validate_firmware_url_ssrf
from app.services.public_host import refuse_a_blocked_name

ADAPTERS = sorted(get_adapter_registry().list_adapters())
# Grandstream has no host of its own: it contacts its phones, through a client for each.
CONNECTS = [a for a in ADAPTERS if a != "grandstream"]


def _make(adapter_id: str, name: str = "device.example") -> Any:
    return get_adapter_registry().create_adapter(
        adapter_id, name, "synthetic-user", "synthetic-word", verify_ssl=False
    )


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A name server with one answer, and every address something connects to."""
    seen: dict[str, Any] = {"answer": "192.0.2.10", "asked": [], "connected": []}

    def lookup(host: Any, port: Any, *_a: Any, **_k: Any) -> list[Any]:
        name = host.decode() if isinstance(host, bytes) else host
        seen["asked"].append(name)
        address = seen["answer"] if name.endswith(".example") else name
        number = int(port) if port else 0
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, number))]

    def connect(_self: socket.socket, address: Any) -> None:
        seen["connected"].append(address[0])
        raise ConnectionRefusedError("nothing is there")

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(socket.socket, "connect", connect)
    return seen


def test_every_adapter_is_covered() -> None:
    assert len(ADAPTERS) >= 13


@pytest.mark.parametrize("adapter_id", ADAPTERS)
def test_making_an_adapter_asks_no_name_server(adapter_id: str, network: dict[str, Any]) -> None:
    _make(adapter_id)

    assert network["asked"] == []


@pytest.mark.parametrize("adapter_id", CONNECTS)
async def test_the_connection_test_does_not_go_there_either(
    adapter_id: str, network: dict[str, Any]
) -> None:
    """It has a client of its own in most adapters."""
    network["answer"] = "127.0.0.1"
    with contextlib.suppress(Exception):
        adapter = _make(adapter_id, "ours-test.example")
        await asyncio.wait_for(adapter.test_connection(), 25)

    assert "ours-test.example" in network["asked"]
    assert network["connected"] == []


@pytest.mark.parametrize("answer", ["127.0.0.1", None])
async def test_the_reason_is_told_for_an_onvif_camera(
    network: dict[str, Any], monkeypatch: pytest.MonkeyPatch, answer: str | None
) -> None:
    """It read "Connection timed out"; and a name without an address was handed on to a
    library that asks the name server again."""
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    network["answer"] = answer or "192.0.2.10"
    if answer is None:
        monkeypatch.setattr("app.core.security_utils._resolve_hostname", lambda _name: [])
    adapter = _make("onvif", "camera-name.example")

    result = await asyncio.wait_for(adapter.test_connection(), 25)

    assert (result.success, result.error_code) == (False, "CONN_FAILED")
    assert ("does not connect to" if answer else "has no address") in str(result.error)
    with pytest.raises(AdapterConnectionError, match="The camera's name"):
        await asyncio.wait_for(adapter.connect(), 25)
    assert network["connected"] == []


async def test_strict_camera_mode_holds_for_a_name(
    network: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """BLOCK_PRIVATE_CAMERA_SUBNETS: the connect's own check lets private addresses through."""
    from app.modules.cameras import schemas

    strict = [*schemas._BLOCKED_NETWORKS, ipaddress.ip_network("10.0.0.0/8")]
    monkeypatch.setattr(schemas, "_BLOCKED_NETWORKS", strict)
    network["answer"] = "10.0.0.5"
    adapter = _make("hikvision", "recorder.example")

    result = await adapter.test_connection()
    assert (result.success, result.error_code) == (False, "CONN_FAILED")
    with pytest.raises(AdapterError, match="blocked address"):
        await adapter.connect()
    assert network["connected"] == []


async def _connect(adapter_id: str, name: str) -> None:
    """``name``: one per test, as a host that failed is left alone for a while."""
    adapter = None
    with contextlib.suppress(Exception):
        adapter = _make(adapter_id, name)
        await asyncio.wait_for(adapter.connect(), 25)
    if adapter is not None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(adapter.disconnect(), 5)


@pytest.mark.parametrize("adapter_id", CONNECTS)
async def test_a_name_that_leads_to_this_host_is_not_connected_to(
    adapter_id: str, network: dict[str, Any]
) -> None:
    network["answer"] = "127.0.0.1"

    await _connect(adapter_id, "ours.example")

    assert "ours.example" in network["asked"]
    assert network["connected"] == []


@pytest.mark.parametrize("adapter_id", CONNECTS)
async def test_a_name_that_leads_to_a_device_is(adapter_id: str, network: dict[str, Any]) -> None:
    """The control: the same call does get as far as a connection."""
    await _connect(adapter_id, "device.example")

    assert set(network["connected"]) == {"192.0.2.10"}


async def test_a_phone_is_checked_at_the_connect_as_well(network: dict[str, Any]) -> None:
    network["answer"] = "127.0.0.1"
    phone = GrandstreamPhoneClient("phone.example", "synthetic-word")
    assert network["asked"] == []

    with pytest.raises(GrandstreamConnectionError):
        await asyncio.wait_for(phone.connect(), 25)

    assert "phone.example" in network["asked"]
    assert network["connected"] == []


@pytest.mark.parametrize(
    ("answer", "refused"), [("169.254.169.254", True), ("10.0.0.5", False)]
)
async def test_a_request_bodys_name_is_looked_up_by_its_route(
    network: dict[str, Any], answer: str, refused: bool
) -> None:
    """The body's own check runs in the event loop: it asked the name server there."""
    network["answer"] = answer
    url = "http://files.example/phone.bin"
    target = RemoteMigrateRequest.validate_target_host("cluster.example")
    assert _validate_firmware_url_ssrf(url, resolve=False) == url
    assert (target, network["asked"]) == ("cluster.example", [])

    for field, check, value in (
        ("target_host", validate_host, target),
        ("download_url", _validate_firmware_url_ssrf, url),
    ):
        if refused:
            with pytest.raises(RequestValidationError) as told:
                await refuse_a_blocked_name(field, check, value)
            assert told.value.errors()[0]["loc"] == ("body", field)
        else:
            await refuse_a_blocked_name(field, check, value)


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST:8443", "127.0.0.1", "[::1]", "a@b"])
def test_what_needs_no_lookup_is_refused_at_once(host: str) -> None:
    with pytest.raises(ValueError, match="Blocked host"):
        validate_host(host, resolve=False)


def test_the_check_of_a_form_still_looks_the_name_up(network: dict[str, Any]) -> None:
    network["answer"] = "169.254.169.254"

    with pytest.raises(ValueError, match="resolves to"):
        validate_host("device.example")
