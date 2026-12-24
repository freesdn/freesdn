# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E871, E1128: a name that an operator entered is looked up outside the event loop.

The lookup waits for the name server. In the event loop it held up every other request of
the worker for as long as the server did not answer."""

from __future__ import annotations

import asyncio
import socket
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.pool import adapter_pool
from app.adapters.registry import adapter_registry
from app.api.v1.endpoints import access_points, controllers, switches
from app.models.core import Controller
from app.modules.ai import api as ai
from app.modules.cameras import api as cameras
from app.modules.voip import adapter_factory as voip_adapters
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_freepbx_base import FreePBXServiceBase
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService
from app.setup import service as setup_service
from app.setup.service import SetupService


@pytest.fixture
def lookups(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """The threads that looked a name up; each name has one public address."""
    threads: list[Any] = []

    def lookup(_host: str, *_args: Any, **_kwargs: Any) -> list[Any]:
        threads.append(threading.current_thread())
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    return threads


async def _ai_provider() -> None:
    found = SimpleNamespace(scalar_one_or_none=lambda: SimpleNamespace(base_url=None))
    user = SimpleNamespace(organization_id=uuid4(), has_permission=lambda _name: True)
    body = ai.ProviderConfigUpdate(base_url="http://ollama.lan.test:11434")
    session = SimpleNamespace(
        execute=AsyncMock(return_value=found), commit=AsyncMock(side_effect=RuntimeError("saved"))
    )
    with pytest.raises(RuntimeError, match="saved"):
        await ai.update_provider("ollama", body, user, session)  # type: ignore[arg-type]


async def _router_fetch() -> None:
    router = SimpleNamespace(
        fetch_url=AsyncMock(return_value={}), close=AsyncMock(), disconnect=AsyncMock()
    )
    service = GatewayMikrotikSystemService.__new__(GatewayMikrotikSystemService)
    service._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    service._get_client = AsyncMock(return_value=router)  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.system.tool_fetch",
        operation="create",
        payload={"url": "https://files.lan.test/a.rsc"},
        target_id=None,
    )
    await service.build_applier(change)(change)


async def _setup_services(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(asyncio, "open_connection", AsyncMock(side_effect=OSError))
    monkeypatch.setattr(setup_service, "_BROKER_CONSUMERS", frozenset())
    await SetupService.__new__(SetupService)._probe_docker_services()


async def _live_pictures(monkeypatch: pytest.MonkeyPatch) -> None:
    pool = cameras._SnapshotCache.__new__(cameras._SnapshotCache)
    real = cameras._pin_url_to_resolved_ip

    def pin(url: str) -> tuple[str, dict[str, str]]:
        real(url)
        raise ValueError("looked up")

    monkeypatch.setattr(cameras, "_pin_url_to_resolved_ip", pin)
    await pool._fetch_loop("a", "cam.lan.test", 80, None, "http://cam.lan.test/picture")


@pytest.mark.parametrize("ask", ["AI provider", "router fetch", "setup", "live pictures"])
async def test_no_lookup_runs_in_the_event_loop(
    monkeypatch: pytest.MonkeyPatch, lookups: list[Any], ask: str
) -> None:
    if ask == "AI provider":
        await _ai_provider()
    elif ask == "router fetch":
        await _router_fetch()
    elif ask == "setup":
        await _setup_services(monkeypatch)
    else:
        await _live_pictures(monkeypatch)

    assert lookups and threading.main_thread() not in lookups


# The address a stored name has first, and what the name server says when asked again.
JUDGED, LATER = "10.77.0.5", "127.0.0.1"
NAME = "gw.lan.test"
CONNECTS = ["gateway client", "gateway adapter", "PBX"]
PAGES = ["access point", "switch", "controller", "its sites"]


def _answers(monkeypatch: pytest.MonkeyPatch, *addresses: str) -> list[Any]:
    """The name server's answers, one lookup after the other (none: it does not answer).
    Returns the thread of each lookup."""
    threads: list[Any] = []

    def lookup(_host: str, *_args: Any, **_kwargs: Any) -> list[Any]:
        threads.append(threading.current_thread())
        if not addresses:
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        address = addresses[min(len(threads), len(addresses)) - 1]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    return threads


def _stored(kind: str = "opnsense") -> Controller:
    return Controller(
        id=uuid4(),
        site_id=uuid4(),
        name="Edge",
        controller_type=kind,
        host=NAME,
        port=443,
        use_ssl=True,
        verify_ssl=False,
        status="unknown",
        config={"username": "admin", "password": "owned-password"},
    )


async def _connect(monkeypatch: pytest.MonkeyPatch, way: str, dialled: list[str]) -> None:
    """Contact a stored device as its pages do; ``dialled`` gets the host it is reached at."""

    async def shared(**built: Any) -> Any:
        dialled.append(built["host"])
        return SimpleNamespace(_connected=True, client=SimpleNamespace())

    def pbx_adapter(row: Any) -> Any:
        dialled.append(row.ip_address)
        return SimpleNamespace(_connected=True)

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", shared)
    monkeypatch.setattr(adapter_pool, "adopt", AsyncMock())
    monkeypatch.setattr(voip_adapters, "build_freepbx_adapter_from_pbx", pbx_adapter)
    if way == "PBX":
        controller = _stored("freepbx")
        pbx = SimpleNamespace(id=controller.id, ip_address=NAME)
        voip = FreePBXServiceBase.__new__(FreePBXServiceBase)
        voip._pbx_cache = {controller.id: pbx}
        await voip._get_client(controller)
        assert pbx.ip_address == NAME, "the stored row keeps its name"
        return
    service = GatewayServiceBase.__new__(GatewayServiceBase)
    service._refuse_deleted = AsyncMock()  # type: ignore[method-assign]
    if way == "gateway client":
        await service._get_client(_stored())
    else:
        await service._get_adapter(_stored())


async def _open_page(monkeypatch: pytest.MonkeyPatch, page: str) -> list[Any]:
    """Get the adapter for a page of a device or of a controller; what was built."""
    built: list[Any] = []

    def build(*args: Any, **kwargs: Any) -> Any:
        built.append(args or kwargs)
        return SimpleNamespace()

    controller = _stored()
    if page in ("access point", "switch"):
        module = access_points if page == "access point" else switches
        monkeypatch.setattr(module, "build_adapter_for_controller", build)
        await module._get_adapter_for_device(SimpleNamespace(controller=controller))
        return built
    monkeypatch.setattr(adapter_registry, "create_adapter", build)
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: controller))
    )
    user = SimpleNamespace(is_superuser=True, is_scoped=False, is_site_limited=False)
    if page == "controller":
        await controllers._get_controller_and_adapter(controller.id, session, user)
    else:
        with pytest.raises(HTTPException) as refused:  # the double has no sites to read
            await controllers.get_controller_remote_sites(controller.id, user, session)
        if not built:
            raise refused.value
    return built


@pytest.mark.parametrize("way", CONNECTS)
async def test_a_stored_device_is_dialled_at_the_address_that_was_judged(
    monkeypatch: pytest.MonkeyPatch, way: str
) -> None:
    """E1128: every page of a gateway, an Omada controller or a PBX saved by name asked the
    name server in the event loop. One lookup, in a thread, and its answer is dialled: a
    second one could say something else."""
    threads, dialled = _answers(monkeypatch, JUDGED, LATER), []
    await _connect(monkeypatch, way, dialled)
    assert dialled == [JUDGED]
    assert len(threads) == 1 and threading.main_thread() not in threads


@pytest.mark.parametrize("page", PAGES)
async def test_a_device_page_checks_the_host_outside_the_event_loop(
    monkeypatch: pytest.MonkeyPatch, page: str
) -> None:
    """E1128: the check before the adapter of a switch, an access point or a controller."""
    threads = _answers(monkeypatch, JUDGED)
    assert len(await _open_page(monkeypatch, page)) == 1
    assert threads and threading.main_thread() not in threads


@pytest.mark.parametrize("way", CONNECTS)
async def test_a_name_that_is_not_found_is_not_called_forbidden(
    monkeypatch: pytest.MonkeyPatch, way: str
) -> None:
    """E1128: with the name server down, the pages said that the controller's host is a
    forbidden destination (400)."""
    dialled: list[str] = []
    _answers(monkeypatch)
    with pytest.raises(HTTPException) as refused:
        await _connect(monkeypatch, way, dialled)
    assert refused.value.status_code == 502 and dialled == []
    assert "name server gave no address" in refused.value.detail
    assert "forbidden" not in refused.value.detail


@pytest.mark.parametrize("way", CONNECTS + PAGES)
@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254"])
async def test_a_name_with_a_forbidden_address_stays_refused(
    monkeypatch: pytest.MonkeyPatch, way: str, address: str
) -> None:
    """The check itself is as strict as before: nothing is built or dialled."""
    reached: list[Any] = []
    _answers(monkeypatch, address)
    with pytest.raises(HTTPException) as refused:
        if way in CONNECTS:
            await _connect(monkeypatch, way, reached)
        else:
            reached = await _open_page(monkeypatch, way)
    assert refused.value.status_code == 400 and reached == []
    assert "forbidden destination" in refused.value.detail
