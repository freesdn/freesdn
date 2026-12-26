# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The SDN reads hold nobody up, and a failure of Proxmox is not the caller's (E1438, E1443)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.core.dependencies import CurrentUser
from app.db.session import CelerySessionLocal
from app.models.core import Controller, Site, User
from app.modules.hypervisor import api
from app.services import hypervisor_sdn
from app.services.hypervisor_operations import HypervisorOperationService
from app.services.hypervisor_sdn import HypervisorSdnService
from tests.tasks.test_no_transaction_across_device_reads import _controller
from tests.tasks.test_no_transaction_across_device_reads import site as site


async def _rename(ctrl: Controller) -> None:
    """What an administrator does on the settings page meanwhile."""
    async with CelerySessionLocal() as db:
        (await db.get(Controller, ctrl.id)).name = "renamed"
        (await db.get(Site, ctrl.site_id)).name = "renamed"
        await db.commit()


@pytest.mark.parametrize(
    "read", ["inspect_sdn", "inspect_sdn_attachments", "inspect_sdn_dependencies", "dry run"]
)
async def test_a_controller_can_be_saved_while_proxmox_answers(
    site: Any, read: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctrl = await _controller(site, "proxmox", "192.0.2.84")
    user = CurrentUser(
        User(id=uuid4(), organization_id=site.org, role="org_admin"), ["*"], scoped=False
    )
    async with CelerySessionLocal() as db:
        seen: list[bool] = []

        async def answer(*_args: Any) -> str:
            seen.append(db.in_transaction())
            await asyncio.wait_for(_rename(ctrl), 5)
            return "read"

        async def build(_ctrl: Any) -> Any:
            name = "get_sdn_dry_run" if read == "dry run" else read
            return SimpleNamespace(**{name: answer})

        async def close(_adapter: Any) -> None:
            return None

        monkeypatch.setattr(hypervisor_sdn, "build_proxmox_adapter", build)
        monkeypatch.setattr(hypervisor_sdn, "close_proxmox_adapter", close)
        service = HypervisorSdnService(db, user)
        ask = {
            "inspect_sdn": service.inspect,
            "inspect_sdn_attachments": service.attachments,
            "inspect_sdn_dependencies": service.dependencies,
            "dry run": lambda cid: service.dry_run(cid, "pve1"),
        }[read]
        assert await ask(ctrl.id) == "read"
    assert seen == [False]


async def test_a_write_still_holds_its_controller_and_site(site: Any) -> None:
    ctrl = await _controller(site, "proxmox", "192.0.2.85")
    user = CurrentUser(
        User(id=uuid4(), organization_id=site.org, role="org_admin"), ["*"], scoped=False
    )
    async with CelerySessionLocal() as db:
        await HypervisorOperationService(db, user)._target(ctrl.id)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(_rename(ctrl), 1)
        await db.rollback()
    await asyncio.wait_for(_rename(ctrl), 5)


@pytest.mark.parametrize("name", ["zones", "vnets", "controllers"])
async def test_a_failed_list_is_a_bad_gateway(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    async def controller(*_args: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def fails(_service: Any, _controller: Any) -> AdapterResult:
        return AdapterResult.fail("SDN collection unavailable")

    monkeypatch.setattr(api, "_get_controller", controller)
    monkeypatch.setattr(api.HypervisorService, f"get_sdn_{name}", fails)
    with pytest.raises(HTTPException) as refused:
        await getattr(api, f"get_sdn_{name}")(uuid4(), session=None, current_user=None)
    assert (refused.value.status_code, refused.value.detail) == (
        502,
        "SDN collection unavailable",
    )
