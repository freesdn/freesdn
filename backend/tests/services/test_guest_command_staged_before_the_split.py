# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E154: a guest command waiting in Pending Changes over the upgrade.

FreeSDN used to send the whole line as one program name and now splits it into a program and
its arguments, so a command staged before runs something else than was reviewed.
"""

from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import HTTPException

from app.models.staging import AdapterPendingChange
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService
from app.services.adapter_staging import AdapterStagingService
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows

PROGRAM = r"C:\Program Files\App\run.exe"


@pytest.fixture
def guest(power):
    """The commands the guest agent was given, as lists of words."""
    power.ran = []

    async def dispatch(request):
        assert request.url.path == "/nodes/pve1/qemu/101/agent/exec"
        power.ran.append(parse_qs(request.content.decode())["command"])
        return httpx.Response(200, json={"data": {"pid": 7}})

    power.handler = dispatch
    return power


async def _stage(c, command, *, before_the_split=False):
    async with c.sessions() as db:
        change = await AdapterStagingService(db).stage_change(
            organization_id=c.org,
            site_id=c.site,
            controller_id=c.controller,
            feature="proxmox.vm.guest_agent_exec",
            operation="create",
            target_id="101",
            payload={"node": "pve1", "vmid": 101, "command": command},
            actor_id=c.user.id,
        )
        if before_the_split:
            row = await db.get(AdapterPendingChange, change.id)
            row.payload = {"node": "pve1", "vmid": 101, "command": command}
            await db.commit()
        return change.id


async def _apply(c, change_id):
    async with c.sessions() as db:
        return await AdapterStagingService(db).apply_change(
            change_id,
            force=True,
            confirmed=True,
            applier=GatewayProxmoxVmService(db).build_applier(None),
            actor_id=c.user.id,
        )


async def test_a_command_staged_before_is_refused_when_it_would_be_split(guest):
    change_id = await _stage(guest, PROGRAM, before_the_split=True)
    with pytest.raises(HTTPException) as refused:
        await _apply(guest, change_id)
    assert refused.value.status_code == 409 and "Stage it again" in refused.value.detail
    assert guest.ran == []
    (row,) = await rows(guest)
    assert row.status == "failed" and "Stage it again" in row.failure_reason


async def test_a_command_of_one_word_staged_before_still_runs(guest):
    assert (await _apply(guest, await _stage(guest, "hostname", before_the_split=True))).status == (
        "applied"
    )
    assert guest.ran == [["hostname"]]


async def test_a_command_staged_now_runs_as_its_words(guest):
    assert (await _apply(guest, await _stage(guest, f'"{PROGRAM}" /all'))).status == "applied"
    assert guest.ran == [[PROGRAM, "/all"]]
