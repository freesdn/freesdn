# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E779: a guest command or file that Proxmox refused before it asked the guest.

On a VM without the guest agent both answered "outcome unknown, reconcile before retrying",
though nothing had reached the guest. They say why now, with the types of the reads.

Proxmox checks the agent before each command it gives the guest. Running a program is one
command. Writing a file is three: open, which empties the file, write and close. So its
answer to a file write alone does not tell that the file was left as it was, and FreeSDN
asks for the agent before it sends one.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, HTTPException

from app.adapters.exceptions import AdapterOutcomeUnknownError
from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.core.dependencies import CurrentUser, get_current_active_user, get_current_user
from app.core.middleware import setup_exception_handlers
from app.models.core import User, UserRole
from app.modules.hypervisor import api
from app.modules.hypervisor.service import HypervisorService
from app.services.adapter_staging import STATUS_RECONCILIATION_REQUIRED
from tests.adapters.test_proxmox_write_outcomes import connected
from tests.modules.test_hypervisor_guest_agent_reads import _says
from tests.modules.test_voip_hypervisor_writes_staged import _ledger
from tests.modules.test_voip_hypervisor_writes_staged import mode as mode
from tests.modules.test_voip_hypervisor_writes_staged import proxmox as proxmox
from tests.services.test_guest_command_staged_before_the_split import _apply, _stage
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows

NOT_RUNNING = "QEMU guest agent is not running"
REFUSALS = [
    (NOT_RUNNING, "guest_agent_not_running", "Install qemu-guest-agent"),
    ("No QEMU guest agent configured", "guest_agent_not_enabled", "Turn it on in Proxmox"),
    ("VM 101 is not running", "guest_agent_vm_stopped", "Start the VM first"),
]
BODIES = {
    "exec": {"command": "hostname"},
    "file-write": {"file": "/tmp/motd", "content": "hello"},
}
ASKED_FIRST = "GET network-get-interfaces"
JSON = "application/json; charset=utf-8"


@pytest.fixture
def guest(db_session: Any, proxmox: Any, mode: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The two writes through their routes, to a host that answers each guest call with
    ``refuses`` (its line for it) or ``forbids`` (403), and takes any other."""
    host = SimpleNamespace(asked=[], refuses={}, forbids=set())

    def answer(request: httpx.Request) -> httpx.Response:
        call = request.url.path.rsplit("/", 1)[-1]
        host.asked.append(f"{request.method} {call}")
        if call in host.forbids:
            return httpx.Response(403, json={"data": None})
        if call in host.refuses:
            return _says(host.refuses[call])
        return httpx.Response(200, json={"data": {"pid": 7}})

    async def connect(self: Any) -> bool:
        self._client = connected(answer)[1]
        self._connected = True
        return True

    async def adapter(_controller: Any) -> ProxmoxAdapter:
        return ProxmoxAdapter(host="192.0.2.1", username="root", password="fixture")

    async def controller(*_args: Any) -> Any:
        return proxmox.ctrl

    monkeypatch.setattr(ProxmoxAdapter, "connect", connect)
    monkeypatch.setattr(HypervisorService, "_get_adapter", staticmethod(adapter))
    monkeypatch.setattr(api, "_get_controller", controller)
    user = User(organization_id=proxmox.org.id, role=UserRole.ORG_ADMIN, is_active=True)
    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(api.router)
    app.dependency_overrides[api.get_db] = lambda: db_session
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: CurrentUser(user, ["*"])
    url = f"/controllers/{proxmox.ctrl.id}/nodes/pve1/qemu/101/agent/"

    async def send(call: str, **body: Any) -> httpx.Response:
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        body = body or {"json": BODIES[call]}
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.post(url + call, params={"confirmed": "true"}, **body)

    host.send = send
    return host


async def _is_a_refusal(db: Any, reply: httpx.Response, reason: str, advice: str) -> None:
    """The page is told the reason, and the ledger that nothing was done."""
    assert reply.status_code == 400, reply.text
    error = reply.json()["error"]
    assert error.get("type") == reason, reply.text
    assert advice in error["message"]
    (row,) = await _ledger(db)
    assert row.status == "failed" and advice in row.failure_reason


@pytest.mark.parametrize(("line", "reason", "advice"), REFUSALS)
async def test_a_command_the_guest_never_got_is_refused(
    db_session: Any, guest: Any, line: str, reason: str, advice: str
) -> None:
    """E779."""
    guest.refuses["exec"] = line
    await _is_a_refusal(db_session, await guest.send("exec"), reason, advice)
    assert guest.asked == ["POST exec"]


async def test_a_file_that_is_described_wrong_is_told_so(guest: Any) -> None:
    """E1925: this route reads its JSON itself, with the answers of all the others."""
    wrong = await guest.send("file-write", json={"file": "relative", "content": 7})
    assert wrong.status_code == 422, wrong.text
    fields = [detail["field"] for detail in wrong.json()["error"]["details"]]
    assert fields == ["body.file", "body.content"]
    assert "relative" not in wrong.text
    broken = await guest.send("file-write", content=b"{", headers={"content-type": JSON})
    assert broken.status_code == 422, broken.text
    form = await guest.send("file-write", data=BODIES["file-write"])
    assert form.status_code == 415, form.text
    assert guest.asked == []


async def test_a_file_of_the_largest_size_arrives(guest: Any) -> None:
    """1 MB of a character that takes six bytes in JSON."""
    body = {"file": "/tmp/motd", "content": "\x07" * 1024**2}
    answer = await guest.send("file-write", json=body)
    assert answer.status_code == 200, answer.text
    assert guest.asked == [ASKED_FIRST, "POST file-write"]


@pytest.mark.parametrize(("line", "reason", "advice"), REFUSALS)
async def test_a_file_is_not_sent_to_a_guest_that_cannot_be_asked(
    db_session: Any, guest: Any, line: str, reason: str, advice: str
) -> None:
    """E779."""
    guest.refuses = {"network-get-interfaces": line, "file-write": line}
    await _is_a_refusal(db_session, await guest.send("file-write"), reason, advice)
    assert guest.asked == [ASKED_FIRST]


@pytest.mark.parametrize("line", [NOT_RUNNING, "VM 101 is not running"])
async def test_a_guest_that_stopped_during_a_file_write_leaves_it_open(
    db_session: Any, guest: Any, line: str
) -> None:
    """E779: the agent answered a moment before, so Proxmox may have opened the file, and
    emptied it, before it said this."""
    guest.refuses["file-write"] = line
    reply = await guest.send("file-write")
    assert reply.status_code == 502, reply.text
    assert reply.json()["error"]["type"] == "outcome_unknown"
    assert guest.asked == [ASKED_FIRST, "POST file-write"]
    (row,) = await _ledger(db_session)
    assert row.status == STATUS_RECONCILIATION_REQUIRED


async def test_a_token_that_may_only_write_files_still_does(db_session: Any, guest: Any) -> None:
    """E779: Proxmox has a privilege for each. An agent that is off is the same for all
    three steps, so that answer to the write itself is a refusal too."""
    guest.forbids = {"network-get-interfaces"}
    written = await guest.send("file-write")
    assert written.status_code == 200, written.text
    assert guest.asked == [ASKED_FIRST, "POST file-write"]
    guest.refuses["file-write"] = "No QEMU guest agent configured"
    refused = await guest.send("file-write")
    assert refused.status_code == 400, refused.text
    assert refused.json()["error"]["type"] == "guest_agent_not_enabled"


async def test_a_command_that_failed_in_the_guest_stays_open(db_session: Any, guest: Any) -> None:
    """E779: only the check before it proves that nothing ran."""
    guest.refuses["exec"] = "VM 101 qga command 'guest-exec' failed - got timeout"
    reply = await guest.send("exec")
    assert reply.status_code == 502, reply.text
    assert reply.json()["error"]["type"] == "outcome_unknown"


async def test_a_vm_that_is_not_running_settles_no_other_write(mode: Any) -> None:
    """E780: the line is the guest agent check's own only on the agent's calls."""
    adapter, client = connected(lambda _request: _says("VM 101 is not running"))
    try:
        with pytest.raises(AdapterOutcomeUnknownError):
            await adapter.start_vm("pve1", 101, force=True)
    finally:
        await client._http.aclose()


async def test_a_staged_command_the_guest_never_got_is_failed(power: Any) -> None:
    """E779: the same from Pending Changes, where an unknown outcome waits for a person."""

    async def refuse(_request: httpx.Request) -> httpx.Response:
        return _says(NOT_RUNNING)

    power.handler = refuse
    change_id = await _stage(power, "hostname")
    with pytest.raises(HTTPException):
        await _apply(power, change_id)
    (row,) = await rows(power)
    assert row.status == "failed" and "Install qemu-guest-agent" in row.failure_reason
