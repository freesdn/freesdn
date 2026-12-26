# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A Proxmox host that is down is noticed at the next look (E1437).

With an API token, connecting sends nothing: the health check called a dead host
connected, and the node sync and the monitor told the shared breaker that it had
answered, until the next discovery, up to an hour later.
"""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterConnectionError
from app.adapters.io_policy import is_device_failure
from app.adapters.proxmox import client as proxmox_client
from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.adapters.proxmox.client import ProxmoxApiError
from app.modules.hypervisor.service import HypervisorService
from app.tasks import sync as sync_tasks
from tests.adapters.test_proxmox_write_outcomes import connected
from tests.modules.test_proxmox_absent_nodes import _Adapter, _Db, _node
from tests.tasks.test_no_transaction_across_device_reads import _config, _controller
from tests.tasks.test_no_transaction_across_device_reads import site as site

NOBODY = httpx.ConnectError("no route to host")
REFUSED = httpx.Response(401, json={"data": None})


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A Proxmox host reached with a token; ``says`` is its answer or its silence."""
    peer = SimpleNamespace(says=None, paths=[])

    def answer(request: httpx.Request) -> httpx.Response:
        peer.paths.append(request.url.path)
        if isinstance(peer.says, Exception):
            raise peer.says
        return peer.says or httpx.Response(200, json={"data": {"version": "9.1"}})

    monkeypatch.setattr(
        proxmox_client,
        "build_async_client",
        lambda **kw: httpx.AsyncClient(**kw, transport=httpx.MockTransport(answer)),
    )
    monkeypatch.setattr(proxmox_client, "_connection_cache", proxmox_client._ConnectionCache())
    monkeypatch.setattr(proxmox_client, "_reachability", proxmox_client._ReachabilityTracker())
    peer.adapter = ProxmoxAdapter(
        host="192.0.2.81", token_id="probe@pam!check", token_secret=uuid4().hex
    )
    return peer


@pytest.mark.parametrize(
    ("says", "well", "unreachable"),
    [(None, True, False), (NOBODY, False, True), (REFUSED, False, False)],
    ids=["answers", "nobody there", "refused"],
)
async def test_the_health_check_asks_a_host_reached_with_a_token(
    host: Any, says: Any, well: bool, unreachable: bool
) -> None:
    host.says = says
    why, silent = await sync_tasks._probe_controller_outcome(host.adapter)
    assert ((why is None), silent) == (well, unreachable), why
    assert set(host.paths) == {"/api2/json/version"}


async def test_only_silence_counts_as_a_host_that_is_down() -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"data": None})

    def silent(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow")

    for handler, error in ((refuse, ProxmoxApiError), (silent, AdapterConnectionError)):
        adapter, client = connected(handler)
        try:
            with pytest.raises(error) as failed:
                await adapter.answers()
            assert is_device_failure(failed.value) is (error is AdapterConnectionError)
        finally:
            await client._http.aclose()


async def _sync(rows: list[Any], adapter: Any, host: str, monkeypatch: Any) -> int:
    async def _get_adapter(_controller: Any) -> Any:
        return adapter

    monkeypatch.setattr(HypervisorService, "_get_adapter", staticmethod(_get_adapter))
    return await HypervisorService(_Db(rows)).sync_nodes(  # type: ignore[arg-type]
        uuid4(), site_id=None, controller=SimpleNamespace(host=host)
    )


class _Silent(_Adapter):
    def __init__(self, error: Exception | None) -> None:
        super().__init__(None)
        self.error = error

    async def answers(self) -> None:
        if self.error is not None:
            raise self.error


async def test_the_node_sync_says_that_the_host_did_not_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(AdapterConnectionError):
        await _sync([], _Silent(AdapterConnectionError("down")), "192.0.2.81", monkeypatch)
    # It answers and refuses the list: nothing is stored, and it is not called down.
    assert await _sync([], _Silent(None), "192.0.2.81", monkeypatch) == 0


@pytest.mark.parametrize(
    ("host", "listed", "stored", "shown"),
    [
        ("192.0.2.81", ["pve1"], None, "192.0.2.81"),
        ("192.0.2.82", ["pve1"], "192.0.2.81", "192.0.2.82"),
        ("[2001:db8::81]", ["pve1"], None, "2001:db8::81"),
        ("a-long-name-of-a-host.with.a.long.domain.example.com", ["pve1"], None, None),
        ("pve.example.com", ["pve1"], "pve.example.com", None),
        ("pve.example.com", ["pve1"], "192.0.2.81", "192.0.2.81"),
        ("192.0.2.81", ["pve1", "pve2"], None, None),
    ],
)
async def test_a_single_node_has_the_address_of_its_controller(
    host: str, listed: list[str], stored: str | None, shown: str | None, monkeypatch: Any
) -> None:
    """E1441: a name was stored as the address, and the first address stayed for good."""
    row = _node("pve1", timedelta(0))
    row.ip_address = stored
    rows = [row]
    assert await _sync(rows, _Adapter(listed), host, monkeypatch) == len(listed)
    assert row.ip_address == shown


async def test_a_cluster_of_which_one_node_was_read_keeps_its_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _node("pve1", timedelta(0))
    row.ip_address = None
    await _sync([row], _Adapter(["pve1", "pve2"], lose="pve2"), "192.0.2.81", monkeypatch)
    assert row.ip_address is None


@pytest.mark.parametrize("silent", [True, False])
async def test_the_monitor_tells_the_breaker_only_of_silence(
    site: Any, silent: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core import device_poll
    from app.services import adapter_proxmox_vm
    from app.tasks import hypervisor

    ctrl = await _controller(site, "proxmox", "192.0.2.83")
    told: list[str] = []
    real = device_poll.PollTurn.failed

    def failed(self: Any, error: Any) -> None:
        real(self, error)
        told.append(str(self.failure))

    monkeypatch.setattr(device_poll.PollTurn, "failed", failed)

    class Cluster:
        async def get_cluster_status(self) -> AdapterResult:
            return AdapterResult.fail("Connection failed")

        get_nodes = get_cluster_status

        async def answers(self) -> None:
            if silent:
                raise AdapterConnectionError("did not answer")

        async def disconnect(self) -> None:
            return None

    async def build(_ctrl: Any) -> Cluster:
        return Cluster()

    monkeypatch.setattr(adapter_proxmox_vm, "build_proxmox_adapter", build)
    await hypervisor._poll_hypervisor_health()
    assert (await _config(ctrl.id))[hypervisor._SNAP_KEY]["reachable"] is False
    assert ("AdapterConnectionError" in told) is silent
