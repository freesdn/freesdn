# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every connection FreeSDN opens to a device is closed again (E717).

* The brain VPN flows (discovery, import, subnet sync) asked the adapter for ``close``.
  The method is ``disconnect`` and no adapter has a ``close``, so each run left its
  connection to the firewall open.
* A connect that a device refused left its HTTP client open: ``async with`` does not run
  its exit for an entry that failed, and ``get_adapter`` and the pool hand nothing over.
* The hypervisor pages connect twice (the builder, then ``async with``) and a connection
  test of an OpenWrt router logs in twice: the second client took the place of the first,
  which nobody closed.

The adapters are the real ones, on a transport that answers for the device.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest

from app.adapters import get_adapter
from app.adapters.exceptions import AdapterAuthenticationError
from app.adapters.mikrotik import client as mikrotik_client
from app.adapters.openwrt import client as openwrt_client
from app.adapters.opnsense import client as opnsense_client
from app.adapters.pfsense import client as pfsense_client
from app.adapters.pool import AdapterConnectionPool
from app.adapters.proxmox import client as proxmox_client
from app.adapters.registry import adapter_registry
from app.core.crypto import encrypt_credential
from app.models.vpn import VPNType
from app.modules.hypervisor.service import HypervisorService
from app.services.brain_vpn import BrainVPNService
from tests.harness_wait import HARNESS_WAIT_SECONDS

MODULES = {
    "opnsense": opnsense_client,
    "pfsense": pfsense_client,
    "mikrotik": mikrotik_client,
    "openwrt": openwrt_client,
    "proxmox": proxmox_client,
}

_LOGIN = {
    "username": "owned-user",
    "password": "owned-secret",
    "api_key": "owned-key",
    "api_secret": "owned-secret",
}


def _result(**data: Any) -> Any:
    return SimpleNamespace(success=True, data=data, message=None, error=None)


@pytest.fixture
async def device(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The HTTP clients the adapters open, and what the device answers on them."""

    async def answer(request: httpx.Request) -> httpx.Response:
        state.requests.append(request)
        given = state.answer(request)
        return await given if isinstance(given, Awaitable) else given

    def build(**kwargs: Any) -> httpx.AsyncClient:
        client = httpx.AsyncClient(**{**kwargs, "transport": httpx.MockTransport(answer)})
        state.clients.append(client)
        return client

    state = SimpleNamespace(
        clients=[], requests=[], answer=lambda _request: httpx.Response(200, json={})
    )
    for module in MODULES.values():
        monkeypatch.setattr(module, "build_async_client", build)
    yield state
    for client in state.clients:
        await client.aclose()


def _all_closed(device: Any) -> bool:
    assert device.clients, "no connection was opened at all"
    return all(client.is_closed for client in device.clients)


# ── The brain VPN flows ─────────────────────────────────────────────────────


def _brain() -> Any:
    return SimpleNamespace(
        id=uuid4(),
        name="brain",
        controller_type="mikrotik",
        site_id=uuid4(),
        host="192.168.77.77",
        username="owned-user",
        password="owned-secret",
        port=443,
        use_ssl=True,
        verify_ssl=False,
        connection_mode="local",
    )


async def _discover(service: BrainVPNService) -> Any:
    return await service.discover_vpn_servers(uuid4(), uuid4())


async def _import(service: BrainVPNService) -> Any:
    return await service.import_from_brain(uuid4(), uuid4(), VPNType.WIREGUARD, "wg-office")


async def _sync(service: BrainVPNService) -> Any:
    return await service.sync_subnets_from_brain(uuid4(), uuid4())


def _brain_service(monkeypatch: pytest.MonkeyPatch, *, answers: bool = True) -> BrainVPNService:
    """The service on a real MikroTik adapter; only what the brain reports is given."""
    create = adapter_registry.create_adapter
    row = {"name": "wg-office", "device": "wg-office", "public_key": "k", "listen_port": 13231}

    def build(*args: Any, **kwargs: Any) -> Any:
        adapter = create(*args, **kwargs)
        fails = None if answers else ValueError("the brain did not answer")
        for name, reply in {
            "get_vpn_status": _result(),
            "get_wireguard_servers": _result(servers=[row]),
            "get_interfaces": _result(interfaces=[]),
            "get_static_routes": _result(routes=[]),
        }.items():
            monkeypatch.setattr(
                adapter, name, AsyncMock(return_value=reply, side_effect=fails), raising=False
            )
        return adapter

    monkeypatch.setattr(adapter_registry, "create_adapter", build)
    site = SimpleNamespace(id=uuid4(), subnets=[])
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: site)),
        flush=AsyncMock(),
        refresh=AsyncMock(),
    )
    service = BrainVPNService(session)  # type: ignore[arg-type]
    monkeypatch.setattr(service, "get_brain_controller", AsyncMock(return_value=_brain()))
    monkeypatch.setattr(service, "_import_profile", AsyncMock())
    return service


@pytest.mark.parametrize("flow", [_discover, _import, _sync])
@pytest.mark.parametrize("answers", [True, False], ids=["answered", "failed"])
async def test_a_brain_flow_closes_its_connection(
    monkeypatch: pytest.MonkeyPatch,
    device: Any,
    flow: Callable[[BrainVPNService], Awaitable[Any]],
    answers: bool,
) -> None:
    service = _brain_service(monkeypatch, answers=answers)
    if answers:
        await flow(service)
    else:
        with pytest.raises(ValueError, match="the brain did not answer"):
            await flow(service)
    assert _all_closed(device)


async def test_a_close_that_fails_does_not_replace_what_the_brain_answered(
    monkeypatch: pytest.MonkeyPatch, device: Any
) -> None:
    from app.adapters.mikrotik.adapter import MikroTikAdapter

    service = _brain_service(monkeypatch)
    closed = AsyncMock(side_effect=OSError("gone"))
    monkeypatch.setattr(MikroTikAdapter, "disconnect", closed)
    servers = await _discover(service)
    assert [server["name"] for server in servers["wireguard"]] == ["wg-office"]
    closed.assert_awaited_once()


# ── A connect the device refused ────────────────────────────────────────────


async def _enter(vendor: str) -> None:
    async with adapter_registry.create_adapter(vendor, host="192.168.77.77", **_LOGIN):
        raise AssertionError("the refused login was taken for a connection")


async def _get(vendor: str) -> None:
    await get_adapter(vendor, "192.168.77.77", **_LOGIN)


async def _pool(vendor: str) -> None:
    await AdapterConnectionPool().get_or_create_shared(
        adapter_id=vendor, controller_id=str(uuid4()), host="192.168.77.77", **_LOGIN
    )


@pytest.mark.parametrize("connect", [_enter, _get, _pool])
@pytest.mark.parametrize("vendor", ["opnsense", "pfsense", "mikrotik"])
async def test_a_refused_login_leaves_no_connection_open(
    device: Any, vendor: str, connect: Callable[[str], Awaitable[None]]
) -> None:
    device.answer = lambda _request: httpx.Response(401, json={})
    with pytest.raises(AdapterAuthenticationError):
        await connect(vendor)
    assert _all_closed(device)


async def test_a_connect_that_is_cancelled_leaves_no_connection_open(device: Any) -> None:
    asked = asyncio.Event()

    async def never(_request: httpx.Request) -> httpx.Response:
        asked.set()
        await asyncio.sleep(HARNESS_WAIT_SECONDS)
        raise AssertionError("the connect was not cancelled")

    device.answer = never
    task = asyncio.create_task(_enter("opnsense"))
    await asyncio.wait_for(asked.wait(), HARNESS_WAIT_SECONDS)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _all_closed(device)


# ── Connected twice, closed once ────────────────────────────────────────────


async def test_a_hypervisor_page_closes_every_connection_it_opened(
    monkeypatch: pytest.MonkeyPatch, device: Any
) -> None:
    monkeypatch.setattr("app.services.device_live_read.take_device_turn", AsyncMock())
    monkeypatch.setattr(proxmox_client, "_ticket_cache", proxmox_client._TicketCache())
    device.answer = lambda _request: httpx.Response(
        200, json={"data": {"ticket": "owned-ticket", "CSRFPreventionToken": "owned-csrf"}}
    )
    controller = SimpleNamespace(
        id=uuid4(),
        host="192.168.77.78",
        port=8006,
        username="",
        use_ssl=True,
        verify_ssl=False,
        config={"username": "owned-user", "password": encrypt_credential("owned-secret")},
    )
    async with await HypervisorService._get_adapter(controller) as adapter:
        assert adapter.is_connected
        assert not device.clients[-1].is_closed
    assert _all_closed(device)


async def test_an_openwrt_connection_test_closes_every_connection_it_opened(device: Any) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        call = json.loads(request.content)
        session = {"ubus_rpc_session": "a" * 32} if call["params"][2] == "login" else {}
        return httpx.Response(200, json={"id": call["id"], "result": [0, session]})

    device.answer = answer
    adapter = adapter_registry.create_adapter("openwrt", host="192.168.77.79", **_LOGIN)
    async with adapter:
        assert (await adapter.test_connection()).success
    assert _all_closed(device)
