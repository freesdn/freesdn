# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A remote migration sends Proxmox an endpoint it can parse.

``pvesh usage /nodes/<n>/qemu/<id>/remote_migrate`` on the lab cluster (VE 9.3):
``--target-endpoint apitoken=<PVEAPIToken=user@realm!token=SECRET>,host=<ADDRESS>
[,fingerprint=<FINGERPRINT>][,port=<PORT>]`` and a required ``--target-bridge``.
FreeSDN sent ``apitoken=<user>:<secret>@<host>:<port>`` with the bridge optional,
so no remote migration could start; the staged path also deleted the source by
default, unlike the direct route and Proxmox. Nothing is contacted here.
"""

from __future__ import annotations

import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from app.adapters.base import AdapterResult
from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.modules.hypervisor.schemas import RemoteMigrateRequest
from app.modules.hypervisor.service import HypervisorService, _remote_endpoint
from app.services.adapter_proxmox_container import GatewayProxmoxContainerService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService

FINGERPRINT = ":".join(["AB"] * 32)


def _request(**changes: Any) -> SimpleNamespace:
    fields = {
        "target_host": "pve-b.example.net",
        "target_port": 8006,
        "target_user": "root@pam!migrate",
        "target_token": "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7",
        "target_fingerprint": None,
        "target_bridge": "vmbr0",
    }
    fields.update(changes)
    return SimpleNamespace(**fields)


def test_the_endpoint_is_proxmoxs_property_string() -> None:
    assert _remote_endpoint(_request()) == (
        "apitoken=PVEAPIToken=root@pam!migrate=0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7,"
        "host=pve-b.example.net,port=8006"
    )
    with_fp = _remote_endpoint(_request(target_fingerprint=FINGERPRINT, target_port=8443))
    assert with_fp.endswith(f",host=pve-b.example.net,port=8443,fingerprint={FINGERPRINT}")


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        # a user without a token name: a remote migration logs in with a token only
        ({"target_user": "root@pam"}, "API token id"),
        ({"target_user": "root@pam!x,host=elsewhere"}, "API token id"),
        ({"target_token": "secret,host=elsewhere"}, "secret"),
        ({"target_token": "a=b"}, "secret"),
        ({"target_fingerprint": "AB:CD,host=elsewhere"}, "fingerprint"),
        ({"target_bridge": None}, "target_bridge is required"),
        ({"target_bridge": "  "}, "target_bridge is required"),
    ],
)
def test_a_value_proxmox_would_misread_is_refused(changes: dict, says: str) -> None:
    with pytest.raises(HTTPException) as refused:
        _remote_endpoint(_request(**changes))
    assert refused.value.status_code == 400
    assert says in str(refused.value.detail)


def _staged(kind: str) -> tuple[Any, MagicMock, str]:
    if kind == "vm":
        svc: Any = GatewayProxmoxVmService(MagicMock())
        method = "remote_migrate_vm"
    else:
        svc = GatewayProxmoxContainerService(MagicMock())
        method = "remote_migrate_container"
    adapter = MagicMock()
    setattr(adapter, method, AsyncMock(return_value=AdapterResult.ok(data={"upid": "T"})))
    adapter.disconnect = AsyncMock(return_value=None)

    async def _get_controller(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_proxmox_adapter(*_a: Any, **_kw: Any) -> Any:
        return adapter

    svc._get_controller = _get_controller
    svc._get_proxmox_adapter = _get_proxmox_adapter
    return svc, adapter, method


def _change(kind: str, payload: dict) -> SimpleNamespace:
    return SimpleNamespace(
        feature=f"proxmox.{kind}.remote_migrate",
        operation="create",
        # A remote migration is catastrophic: the staged path needs confirmed.
        payload={"node": "pve1", "confirmed": True, **payload},
        target_id="101",
        controller_id=uuid4(),
        organization_id=uuid4(),
    )


ENDPOINT = "apitoken=PVEAPIToken=root@pam!m=s,host=pve-b.example.net"


@pytest.mark.parametrize("kind", ["vm", "container"])
async def test_the_staged_path_keeps_the_source_unless_asked(kind: str) -> None:
    svc, adapter, method = _staged(kind)
    change = _change(
        kind,
        {"target_endpoint": ENDPOINT, "target_storage": "local-lvm", "target_bridge": "1"},
    )
    await svc.build_applier(change)(change)
    kwargs = getattr(adapter, method).await_args.kwargs
    assert kwargs["delete_source"] is False
    assert kwargs["target_bridge"] == "1"


@pytest.mark.parametrize("kind", ["vm", "container"])
async def test_the_staged_path_requires_a_bridge(kind: str) -> None:
    svc, adapter, method = _staged(kind)
    change = _change(kind, {"target_endpoint": ENDPOINT, "target_storage": "local-lvm"})
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400
    assert "target_bridge" in str(refused.value.detail)
    getattr(adapter, method).assert_not_awaited()


def _asked(host: str) -> RemoteMigrateRequest:
    fields = vars(_request(target_host=host))
    return RemoteMigrateRequest(**fields, target_storage="local-lvm")


@pytest.mark.parametrize(
    ("host", "sent"),
    [
        ("192.168.10.20", "192.168.10.20"),
        ("10.1.2.3", "10.1.2.3"),
        ("fd12:3456::20", "fd12:3456::20"),
        ("8.8.8.8", "8.8.8.8"),
        (" PVE-B.example.net ", "pve-b.example.net"),
    ],
)
def test_the_target_may_be_on_the_private_network(
    monkeypatch: pytest.MonkeyPatch, host: str, sent: str
) -> None:
    """E150: a private address was refused, and that is where the other cluster is."""
    monkeypatch.setattr("app.core.security_utils._resolve_hostname", lambda _n: ["10.1.2.3"])
    assert f",host={sent},port=8006" in _remote_endpoint(_asked(host))


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "metadata.google.internal",
        # not a host alone: Proxmox would misread its endpoint
        "https://192.168.10.20",
        "192.168.10.20:8006",
        "[fd12:3456::20]",
        "192.168.10.20,port=1",
        "root@192.168.10.20",
        "",
    ],
)
def test_an_unsafe_or_malformed_target_stays_refused(
    monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    """E150: loopback, link-local and metadata addresses are refused as everywhere else."""
    monkeypatch.setattr("app.core.security_utils._resolve_hostname", lambda _n: ["127.0.0.1"])
    with pytest.raises(ValidationError):
        _asked(host)


@pytest.mark.parametrize("kind", ["vm", "container"])
@pytest.mark.parametrize("leads_to", ["127.0.0.1", "10.1.2.3"])
async def test_the_route_refuses_a_name_that_leads_to_this_host(
    monkeypatch: pytest.MonkeyPatch, kind: str, leads_to: str
) -> None:
    """E150, E908: the request body looks no name up, as it is read in the event loop; the
    route does, in a thread, before anything goes to Proxmox."""
    from app.modules.hypervisor import api

    looked_up_in: list[str] = []

    def resolve(_name: str) -> list[str]:
        looked_up_in.append(threading.current_thread().name)
        return [leads_to]

    monkeypatch.setattr("app.core.security_utils._resolve_hostname", resolve)
    monkeypatch.setattr(api, "_get_controller", AsyncMock(return_value=SimpleNamespace()))
    sent = AsyncMock(return_value=AdapterResult.ok({"task": "UPID:pve1:1"}))
    monkeypatch.setattr(HypervisorService, f"remote_migrate_{kind}", sent)
    route = getattr(api, f"remote_migrate_{kind}")
    body = _asked("other-cluster.example.net")
    assert looked_up_in == []

    called = route(uuid4(), body, "pve1", 100, session=MagicMock(), current_user=MagicMock())
    if leads_to == "127.0.0.1":
        with pytest.raises(RequestValidationError) as refused:
            await called
        assert refused.value.errors()[0]["loc"] == ("body", "target_host")
        sent.assert_not_awaited()
    else:
        assert await called == {"task": "UPID:pve1:1"}
    assert looked_up_in and threading.main_thread().name not in looked_up_in


@pytest.mark.parametrize("path", ["direct", "staged"])
@pytest.mark.parametrize("restart", [False, True])
async def test_a_container_is_never_asked_to_move_live(
    monkeypatch: pytest.MonkeyPatch, path: str, restart: bool
) -> None:
    """E151: both paths asked for a live migration unless told otherwise. Proxmox has none for
    a container, so a running one could not be moved, and the direct route had no ``restart``."""
    adapter = ProxmoxAdapter(host="pve-a.example.net", username="u@pam!t", password="x")
    adapter._client = client = MagicMock()
    client.post = AsyncMock(return_value="UPID:pve1:1")
    monkeypatch.setattr(adapter, "_ensure_connected", lambda: None)

    if path == "staged":
        svc, _, _ = _staged("container")
        svc._get_proxmox_adapter = AsyncMock(return_value=adapter)
        monkeypatch.setattr(adapter, "disconnect", AsyncMock())
        asked = {"target_endpoint": ENDPOINT, "target_storage": "local-lvm", "target_bridge": "1"}
        change = _change("container", asked | ({"restart": True} if restart else {}))
        await svc.build_applier(change)(change)
    else:
        from app.modules.hypervisor.schemas import RemoteMigrateContainerRequest

        kept: dict[str, Any] = {}

        async def _write(*_a: Any, perform: Any, payload: dict[str, Any], **_kw: Any) -> Any:
            kept.update(payload)
            return await perform()

        monkeypatch.setattr("app.services.device_writes.write_controller_config", _write)
        monkeypatch.setattr(ProxmoxAdapter, "__aenter__", AsyncMock(return_value=adapter))
        monkeypatch.setattr(ProxmoxAdapter, "__aexit__", AsyncMock(return_value=None))
        direct = HypervisorService(MagicMock())
        monkeypatch.setattr(direct, "_get_adapter", AsyncMock(return_value=adapter))
        fields = vars(_request()) | ({"restart": True} if restart else {})
        body = RemoteMigrateContainerRequest.model_construct(**fields, target_storage="local-lvm")
        result = await direct.remote_migrate_container(MagicMock(), "pve1", 101, body)
        assert result.success
        assert (kept["restart"], "online" in kept) == (restart, False)

    sent = client.post.await_args.kwargs["data"]
    assert "online" not in sent
    assert sent.get("restart") == (1 if restart else None)
