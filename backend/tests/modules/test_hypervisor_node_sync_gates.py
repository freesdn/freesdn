# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The device sync asks a Proxmox cluster only where the Proxmox monitor would (E1336).

It signed in to every active cluster every 15 minutes: also to one whose sync is paused, to
one of an organization that switched the Hypervisor module off, and beside another poller.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.models.core import Controller, Organization, Site
from app.modules.hypervisor.module import HypervisorModule
from app.modules.models import OrganizationModule


@pytest.fixture
def turns(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    seen = SimpleNamespace(asked=[], failed=[], skip=None, error=None)

    @asynccontextmanager
    async def _poll(**_kwargs: Any) -> Any:
        yield SimpleNamespace(skipped=bool(seen.skip), reason=seen.skip, failed=seen.failed.append)

    async def _sync(_self: Any, controller_id: UUID, **_kwargs: Any) -> int:
        seen.asked.append(controller_id)
        if seen.error:
            raise seen.error
        return 1

    monkeypatch.setattr("app.core.device_poll.device_poll", _poll)
    monkeypatch.setattr("app.modules.hypervisor.service.HypervisorService.sync_nodes", _sync)
    return seen


async def _cluster(db: Any, **values: Any) -> Controller:
    org = Organization(name="pve", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    cluster = Controller(
        name="pve",
        site_id=site.id,
        controller_type="proxmox",
        host="192.0.2.9",
        port=8006,
        config={},
        is_active=True,
        **values,
    )
    db.add(cluster)
    await db.flush()
    return cluster


async def test_it_leaves_a_paused_cluster_and_a_switched_off_module_alone(
    db_session: Any, turns: SimpleNamespace
) -> None:
    polled = await _cluster(db_session, sync_enabled=True)
    await _cluster(db_session, sync_enabled=False)
    off = await _cluster(db_session, sync_enabled=True)
    site = await db_session.get(Site, off.site_id)
    db_session.add(
        OrganizationModule(
            organization_id=site.organization_id, module_id="hypervisor", is_enabled=False
        )
    )
    await db_session.commit()

    await HypervisorModule().pre_device_sync(db_session)

    assert turns.asked == [polled.id]


async def test_it_takes_the_clusters_turn(db_session: Any, turns: SimpleNamespace) -> None:
    cluster = await _cluster(db_session, sync_enabled=True)
    turns.skip = "discovery is reading it"
    await HypervisorModule().pre_device_sync(db_session)
    assert turns.asked == []

    turns.skip, turns.error = None, ConnectionError("no route")
    await HypervisorModule().pre_device_sync(db_session)
    assert turns.asked == [cluster.id]
    assert turns.failed == [turns.error]  # the shared breaker hears of it
