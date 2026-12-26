# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every request that connects to a PBX closes its connection again (E1496).

The adapter pool was to close them and takes five per PBX: from the sixth request on nobody
did, and each left a manager (AMI) session that logs in again for as long as FreeSDN runs.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.pool import adapter_pool
from app.modules.voip import adapter_factory
from app.services.adapter_freepbx_base import FreePBXServiceBase
from app.services.adapter_freepbx_extensions import FreePBXExtensionsService
from app.services.adapter_freepbx_inbound_routes import FreePBXInboundRoutesService
from app.services.adapter_freepbx_ivr import FreePBXIVRService
from app.services.adapter_freepbx_queues import FreePBXQueuesService
from app.services.adapter_freepbx_ring_groups import FreePBXRingGroupsService
from app.services.adapter_freepbx_trunks import FreePBXTrunksService

READS = [
    (FreePBXExtensionsService, "list_extensions", ()),
    (FreePBXExtensionsService, "get_extension", ("7920",)),
    (FreePBXInboundRoutesService, "list_inbound_routes", ()),
    (FreePBXIVRService, "list_ivrs", ()),
    (FreePBXQueuesService, "list_queues", ()),
    (FreePBXQueuesService, "get_queue", ("7931",)),
    (FreePBXRingGroupsService, "list_ring_groups", ()),
    (FreePBXRingGroupsService, "get_ring_group", ("7951",)),
    (FreePBXTrunksService, "list_trunks", ()),
    (FreePBXTrunksService, "get_trunk", ("3",)),
]
WRITES = [
    (FreePBXExtensionsService, "pbx.extension.delete"),
    (FreePBXInboundRoutesService, "pbx.inbound_route.delete"),
    (FreePBXIVRService, "pbx.ivr.delete"),
    (FreePBXQueuesService, "pbx.queue.delete"),
    (FreePBXRingGroupsService, "pbx.ring_group.delete"),
    (FreePBXTrunksService, "pbx.trunk.delete"),
]


class _Client:
    """A connected PBX: answers every call with one row, or fails it."""

    def __init__(self, answers: bool) -> None:
        self.answers, self.open = answers, True

    async def disconnect(self) -> None:
        self.open = False

    def __getattr__(self, name: str) -> Any:
        async def _call(*_a: Any, **_k: Any) -> AdapterResult:
            assert self.open, "asked after it was closed"
            if not self.answers:
                raise ConnectionResetError("the PBX went away")
            return AdapterResult.ok(data=[{"id": "1"}] if name.startswith("list") else {"id": "1"})

        return _call


def _service(cls: Any, client: _Client) -> Any:
    svc = cls.__new__(cls)

    async def _controller(*_a: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def _get_client(*_a: Any) -> Any:
        return client

    svc._get_controller, svc._get_client = _controller, _get_client
    return svc


@pytest.mark.parametrize("answers", [True, False])
@pytest.mark.parametrize(("cls", "read", "args"), READS, ids=[r[1] for r in READS])
async def test_a_read_closes_its_connection(cls: Any, read: str, args: Any, answers: bool) -> None:
    client = _Client(answers)
    ask = getattr(_service(cls, client), read)(uuid4(), uuid4(), *args)
    if answers:
        await ask
    else:
        with pytest.raises(ConnectionResetError):
            await ask
    assert not client.open


@pytest.mark.parametrize("answers", [True, False])
@pytest.mark.parametrize(("cls", "feature"), WRITES, ids=[w[1] for w in WRITES])
async def test_an_applied_change_closes_its_connection(
    cls: Any, feature: str, answers: bool
) -> None:
    client = _Client(answers)
    change = SimpleNamespace(
        controller_id=uuid4(), organization_id=uuid4(), feature=feature, target_id="7", payload={}
    )
    apply = _service(cls, client).build_applier(change)(change)
    if answers:
        await apply
    else:
        with pytest.raises(ConnectionResetError):
            await apply
    assert not client.open


async def test_many_requests_leave_no_connection_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """Seven requests in a row: two more than the pool takes for one PBX."""
    made: list[_Client] = []

    def _build(_pbx: Any) -> Any:
        client = _Client(answers=True)
        client._connected = True  # type: ignore[attr-defined]
        made.append(client)
        return client

    async def _pass(*_a: Any, **_k: Any) -> Any:
        return None

    monkeypatch.setattr(adapter_factory, "build_freepbx_adapter_from_pbx", _build)
    monkeypatch.setattr("app.services.device_live_read.take_device_turn", _pass)
    monkeypatch.setattr(FreePBXServiceBase, "allowed_addresses", _pass)
    monkeypatch.setattr(FreePBXServiceBase, "_pin_controller_host", _pass)
    pbx = SimpleNamespace(id=uuid4(), ip_address="192.0.2.31")

    async def _controller(*_a: Any) -> Any:
        return SimpleNamespace(id=pbx.id, controller_type="freepbx")

    for _ in range(7):
        svc: Any = FreePBXQueuesService.__new__(FreePBXQueuesService)
        svc._pbx_cache, svc._get_controller = {pbx.id: pbx}, _controller
        await svc.list_queues(pbx.id, uuid4())
    try:
        assert len(made) == 7
        assert [client.open for client in made] == [False] * 7
        assert not adapter_pool._connections.get(str(pbx.id))
    finally:
        await adapter_pool.close_controller_connections(str(pbx.id))


@pytest.mark.parametrize("waits_in", ["rest login", "version"])
async def test_a_connect_that_is_cut_off_closes_what_was_up(waits_in: str) -> None:
    """A request cancelled while the web login or the version is awaited: the manager
    session was already logged in and stayed."""
    adapter = FreePBXAdapter(
        host="192.0.2.31", username="admin", password="x", ami_username="m", ami_secret="x"
    )
    waiting = asyncio.Event()
    closed: list[str] = []

    async def _wait() -> None:
        waiting.set()
        await asyncio.Event().wait()

    async def _ok(*_a: Any) -> None:
        return None

    def _part(name: str) -> Any:
        async def _close() -> None:
            closed.append(name)

        return SimpleNamespace(
            connected=True,
            api_available=True,
            connect=_wait if (name, waits_in) == ("rest", "rest login") else _ok,
            get_version=_wait,
            disconnect=_close,
        )

    adapter._ami, adapter._ari, adapter._rest = _part("ami"), _part("ari"), _part("rest")
    connecting = asyncio.create_task(adapter.connect())
    await asyncio.wait_for(waiting.wait(), 5)
    connecting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await connecting
    assert closed == ["ami", "ari", "rest"]
