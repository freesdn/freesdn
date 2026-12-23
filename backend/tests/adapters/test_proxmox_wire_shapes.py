# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Requests and replies in the shape Proxmox VE uses, where FreeSDN had another.

The node chart's memory (E146), a guest command (E154), the terminal ticket (E156) and a
clone's options (E158). A fake HTTP transport stands in for Proxmox.
"""

from types import SimpleNamespace
from urllib.parse import parse_qs
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.services.adapter_proxmox_container import GatewayProxmoxContainerService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService, _validate_guest_command
from tests.adapters.test_proxmox_write_outcomes import UPID, connected


@pytest.fixture
def proxmox(monkeypatch):
    monkeypatch.setattr("app.adapters.proxmox.client._is_adapter_read_only", lambda: False)
    state = SimpleNamespace(writes=[], answers={})

    def dispatch(request):
        if request.method != "GET":
            body = parse_qs(request.content.decode(), keep_blank_values=True)
            state.writes.append((request.url.path, body))
        return httpx.Response(200, json={"data": state.answers.get(request.url.path, UPID)})

    state.adapter = connected(dispatch)[0]
    return state


async def test_a_nodes_chart_has_its_memory(proxmox):
    """E146: a node's points name memory memused and memtotal, a guest's mem and maxmem."""
    proxmox.answers["/nodes/pve1/rrddata"] = [
        {"time": 1766300400, "cpu": 0.1, "maxcpu": 8, "memused": 6.5e9, "memtotal": 16.6e9},
        {"time": 1766300460, "maxcpu": 8, "memtotal": 16.6e9},
    ]
    proxmox.answers["/nodes/pve1/qemu/101/rrddata"] = [
        {"time": 1766300400, "cpu": 0.1, "maxcpu": 2, "mem": 1.5e9, "maxmem": 4e9}
    ]
    node = (await proxmox.adapter.get_node_rrd("pve1")).data
    assert [(p.mem, p.maxmem) for p in node] == [(6.5e9, 16.6e9), (None, 16.6e9)]
    guest = (await proxmox.adapter.get_vm_rrd("pve1", 101)).data
    assert [(p.mem, p.maxmem) for p in guest] == [(1.5e9, 4e9)]


@pytest.mark.parametrize(
    ("command", "words"),
    [
        ("ls -l /var/log", ["ls", "-l", "/var/log"]),
        ("hostname", ["hostname"]),
        ("sh -c 'df -h | tail -1'", ["sh", "-c", "df -h | tail -1"]),
        ('touch "/srv/two words" ""', ["touch", "/srv/two words", ""]),
        ("echo a#b #c", ["echo", "a#b", "#c"]),
        (r"C:\Windows\System32\ipconfig.exe /all", [r"C:\Windows\System32\ipconfig.exe", "/all"]),
        (r'"C:\Program Files\app\run.exe" -v', [r"C:\Program Files\app\run.exe", "-v"]),
    ],
)
async def test_a_guest_command_is_sent_as_program_and_arguments(proxmox, command, words):
    """E154: the whole line was sent as the program's name, so only a command without
    arguments ever ran."""
    assert _validate_guest_command(command) == command
    result = await proxmox.adapter.agent_exec("pve1", 101, command, "typed in", force=True)
    assert result.success
    assert proxmox.writes == [
        ("/nodes/pve1/qemu/101/agent/exec", {"command": words, "input-data": ["typed in"]})
    ]


@pytest.mark.parametrize("command", ['sh -c "df -h', "echo it's", "   "])
def test_a_command_that_cannot_be_split_is_refused(command):
    """E154: refused with 400 before a change is staged or Proxmox is asked."""
    with pytest.raises(HTTPException) as refused:
        _validate_guest_command(command)
    assert refused.value.status_code == 400


@pytest.mark.parametrize(
    ("vm_type", "console", "path", "body"),
    [
        ("qemu", "vnc", "/nodes/pve1/qemu/101/vncproxy", {"websocket": ["1"]}),
        ("lxc", "vnc", "/nodes/pve1/lxc/101/vncproxy", {"websocket": ["1"]}),
        ("qemu", "term", "/nodes/pve1/qemu/101/termproxy", {}),
        ("lxc", "term", "/nodes/pve1/lxc/101/termproxy", {}),
        ("qemu", "spice", "/nodes/pve1/qemu/101/spiceproxy", {}),
    ],
)
async def test_only_a_vnc_ticket_asks_for_a_websocket(proxmox, vm_type, console, path, body):
    """E156: termproxy has no such parameter and Proxmox refused the call."""
    assert (await proxmox.adapter.get_console_proxy("pve1", 101, vm_type, console)).success
    assert proxmox.writes == [(path, body)]


async def _apply_clone(proxmox, monkeypatch, kind, options):
    service = {"vm": GatewayProxmoxVmService, "container": GatewayProxmoxContainerService}[kind](
        None
    )

    async def controller(*_ids):
        return None

    async def adapter(_controller):
        return proxmox.adapter

    monkeypatch.setattr(service, "_get_controller", controller)
    monkeypatch.setattr(service, "_get_proxmox_adapter", adapter)
    change = SimpleNamespace(
        feature=f"proxmox.{kind}.clone",
        operation="create",
        payload={"node": "pve1", "newid": 201, **options},
        target_id="101",
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    return await service.build_applier(change)(change)


@pytest.mark.parametrize(
    ("kind", "path", "options"),
    [
        (
            "vm",
            "/nodes/pve1/qemu/101/clone",
            {"name": "copy", "pool": "lab", "snapname": "clean", "format": "qcow2"},
        ),
        (
            "container",
            "/nodes/pve1/lxc/101/clone",
            {"hostname": "copy", "pool": "lab", "snapname": "clean"},
        ),
    ],
)
async def test_a_staged_clone_takes_a_pool_and_a_snapshot(
    proxmox, monkeypatch, kind, path, options
):
    """E158: the staged keys pool, snapname and format failed the apply with a TypeError."""
    result = await _apply_clone(proxmox, monkeypatch, kind, options)
    assert result.success
    expected = {"newid": ["201"], "full": ["1"], **{k: [v] for k, v in options.items()}}
    assert proxmox.writes == [(path, expected)]


@pytest.mark.parametrize("kind", ["vm", "container"])
async def test_a_staged_clone_with_guest_settings_says_what_it_cannot_set(
    proxmox, monkeypatch, kind
):
    """E158: a guest setting is not part of a clone; it failed with a TypeError as well."""
    with pytest.raises(HTTPException) as refused:
        await _apply_clone(proxmox, monkeypatch, kind, {"cores": 4, "net0": "x"})
    assert refused.value.status_code == 400
    assert "cores, net0" in refused.value.detail
    assert proxmox.writes == []
