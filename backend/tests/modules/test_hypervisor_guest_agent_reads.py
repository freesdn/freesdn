# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E732 and E780: a page can tell that a VM's guest agent, or the VM itself, does not run.

Proxmox refuses every guest agent call of such a VM with HTTP 500 and a line of its own. The
reads passed on "ProxmoxApiError" alone, as for any failure, so the VM's Agent tab offered to
try again instead of saying to install the agent. The error's ``type`` names the reason now.

The routes, the service, the adapter and its client are the real ones; the host is a fake.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI

from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.core.dependencies import CurrentUser, get_current_active_user, get_current_user
from app.core.middleware import setup_exception_handlers
from app.models.core import User, UserRole
from app.modules.hypervisor import api
from app.modules.hypervisor.service import HypervisorService
from tests.adapters.test_proxmox_write_outcomes import connected

Ask = Callable[[str, httpx.Response], Awaitable[httpx.Response]]

#: The three reads, and the status each has always failed with.
READS = {"info": 502, "exec-status/42": 400, "file-read": 400}


def _says(message: str) -> httpx.Response:
    """A refusal as Proxmox VE 9 answers it."""
    return httpx.Response(500, json={"data": None, "message": message + "\n"})


def _says_in_the_status_line(message: str) -> httpx.Response:
    """The same from a version whose JSON has no message."""
    line = {"reason_phrase": message.encode()}
    return httpx.Response(500, json={"data": None}, extensions=line)


@pytest.fixture
def ask(monkeypatch: pytest.MonkeyPatch) -> Ask:
    """One guest agent read through its route, with what the host answers."""
    host = SimpleNamespace(answer=None)

    async def connect(self: Any) -> bool:
        self._client = connected(lambda _request: host.answer)[1]
        self._connected = True
        return True

    async def adapter(_controller: Any) -> ProxmoxAdapter:
        return ProxmoxAdapter(host="192.0.2.1", username="root", password="fixture")

    async def controller(*_args: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    monkeypatch.setattr(ProxmoxAdapter, "connect", connect)
    monkeypatch.setattr(HypervisorService, "_get_adapter", staticmethod(adapter))
    monkeypatch.setattr(api, "_get_controller", controller)
    user = User(id=uuid4(), organization_id=uuid4(), role=UserRole.ORG_ADMIN, is_active=True)
    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(api.router)
    app.dependency_overrides[api.get_db] = lambda: None
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: CurrentUser(user, ["*"])

    async def one(read: str, answer: httpx.Response) -> httpx.Response:
        host.answer = answer
        url = f"/controllers/{uuid4()}/nodes/pve1/qemu/101/agent/{read}"
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            if read == "file-read":
                return await client.post(url, json={"file": "/etc/hostname"})
            return await client.get(url)

    return one


@pytest.mark.parametrize("answers", [_says, _says_in_the_status_line])
@pytest.mark.parametrize(
    ("line", "reason", "advice"),
    [
        ("QEMU guest agent is not running", "guest_agent_not_running", "Install qemu-guest-agent"),
        ("No QEMU guest agent configured", "guest_agent_not_enabled", "Turn it on in Proxmox"),
        ("VM 101 is not running", "guest_agent_vm_stopped", "Start the VM first"),
    ],
)
@pytest.mark.parametrize("read", READS)
async def test_a_vm_without_its_agent_says_so(
    ask: Ask, read: str, line: str, reason: str, advice: str, answers: Any
) -> None:
    """E732, and E780 for the stopped VM: the status stays, the type tells the reason, and
    the words say what to do."""
    reply = await ask(read, answers(line))
    assert reply.status_code == READS[read], reply.text
    error = reply.json()["error"]
    assert error.get("type") == reason, reply.text
    # The page of beta.3 goes by these two words.
    assert "guest agent" in error["message"] and advice in error["message"]


@pytest.mark.parametrize("read", READS)
async def test_any_other_failure_is_no_missing_agent(ask: Ask, read: str) -> None:
    """E732: there it helps to try again, and Proxmox's own words stay out of the reply."""
    line = "VM 101 qga command 'guest-network-get-interfaces' failed - got timeout"
    reply = await ask(read, _says(line))
    assert reply.status_code == READS[read], reply.text
    error = reply.json()["error"]
    assert "type" not in error and error["message"] == "ProxmoxApiError"
