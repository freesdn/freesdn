# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1923: a list that a process keeps for some seconds is not served after a change.

A change is sent by whichever process gets the request. The others went on serving what they
had read before it: the lists of a MikroTik for up to 30 seconds, the rules and aliases of an
OPNsense and the page of a Proxmox cluster for up to 10.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints import adapter_mikrotik_system as mikrotik
from app.core.device_slot import controller_slot_key, note_change
from app.modules.hypervisor import service as hypervisor
from app.services import adapter_opnsense_firewall as opnsense


def _box() -> Any:
    host = f"kept-{uuid4().hex[:12]}.example.net"
    return SimpleNamespace(id=uuid4(), host=host, port=443, connection_mode="direct", config={})


def _mikrotik(box: Any, asked: list[int], _monkeypatch: Any) -> Any:
    async def fetch() -> dict[str, Any]:
        asked.append(1)
        return {"items": [len(asked)]}

    async def read() -> Any:
        page = await mikrotik._paginate_cached(
            organization_id=box.id,
            controller_id=box.id,
            endpoint_key="services",
            query_hash="",
            fetch=fetch,
            limit=5,
            offset=0,
            ctrl=box,
        )
        return page["items"][0]

    return read


def _opnsense(method: str, answer: str) -> Any:
    def build(box: Any, asked: list[int], monkeypatch: Any) -> Any:
        async def rows() -> list[dict[str, Any]]:
            asked.append(1)
            return [{"uuid": str(len(asked))}]

        async def resolve(*_args: Any) -> Any:
            return box

        async def client(_ctrl: Any) -> Any:
            return SimpleNamespace(**{answer: rows})

        service = opnsense.GatewayOpnsenseFirewallService(None)  # type: ignore[arg-type]
        monkeypatch.setattr(service, "_resolve_controller_or_gateway", resolve)
        monkeypatch.setattr(service, "_get_client", client)

        async def read() -> int:
            return int((await getattr(service, method)(box.id, box.id))["items"][0]["uuid"])

        return read

    return build


def _proxmox(box: Any, asked: list[int], monkeypatch: Any) -> Any:
    async def uncached(_self: Any, _controller: Any) -> Any:
        asked.append(1)
        return hypervisor.HypervisorDashboardResponse.model_construct(cluster_name=str(len(asked)))

    monkeypatch.setattr(hypervisor.HypervisorService, "_get_dashboard_uncached", uncached)
    monkeypatch.setattr(hypervisor.dashboard_metrics, "controller_fingerprint", lambda _c: "f")
    service = hypervisor.HypervisorService(None)  # type: ignore[arg-type]

    async def read() -> int:
        return int((await service.get_dashboard(box)).cluster_name)

    return read


@pytest.mark.parametrize(
    "build",
    [
        _mikrotik,
        _opnsense("list_rules", "get_firewall_rules"),
        _opnsense("list_aliases", "get_aliases"),
        _proxmox,
    ],
    ids=["mikrotik", "opnsense rules", "opnsense aliases", "proxmox"],
)
async def test_what_was_read_before_a_change_is_read_again(build: Any, monkeypatch: Any) -> None:
    box, asked = _box(), []
    read = build(box, asked, monkeypatch)
    assert [await read(), await read()] == [1, 1]

    await note_change(controller_slot_key(box))

    assert [await read(), await read()] == [2, 2]


async def test_without_the_store_a_list_is_kept_as_before(monkeypatch: Any) -> None:
    def gone(_devices: Any) -> float:
        raise ConnectionError("no Valkey")

    monkeypatch.setattr("app.core.device_slot.changed_at", gone)
    asked: list[int] = []
    read = _mikrotik(_box(), asked, monkeypatch)
    assert [await read(), await read()] == [1, 1]
