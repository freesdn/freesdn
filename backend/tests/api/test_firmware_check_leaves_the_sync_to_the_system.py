"""A caller's firmware check never runs the module device sync (12-17 evening security
review, Medium).

The sync writes every organization's and site's device rows. Run inside the check, a
site-limited user with a write grant on site A and a read grant on site B, checking A,
had it write B's device rows too. The system keeps the registry current on its own
(startup, module changes, the 15-minute ``sync.sync_module_devices``), and its callers
of ``check_updates`` still sync first.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api.v1.endpoints import firmware as endpoint
from app.services import firmware as service
from app.services.device_sync import DeviceSyncService


class _Stop(Exception):
    """Raised by the fake session at the first query: the sync decision is made."""


class _Session:
    def __init__(self) -> None:
        self.committed = False

    async def execute(self, *_a, **_k):
        raise _Stop

    async def commit(self) -> None:
        self.committed = True


async def test_the_check_endpoint_asks_for_no_registry_sync(monkeypatch) -> None:
    seen: dict = {}

    async def _check(session, **kwargs):
        seen.update(kwargs)
        return {"checked": 0}

    monkeypatch.setattr(service.PersistentFirmwareService, "check_updates", _check)
    monkeypatch.setattr(endpoint, "_validate_site_grant", lambda *_a: None)
    monkeypatch.setattr(endpoint, "site_ids_for_request", lambda *_a: {uuid4()})
    session = _Session()
    user = SimpleNamespace(organization_id=uuid4())

    data = endpoint.CheckUpdatesRequest(site_id=uuid4())
    result = await endpoint.check_updates(data, session=session, user=user)

    assert result == {"checked": 0}
    assert seen["sync_registry"] is False
    assert session.committed


@pytest.mark.parametrize("sync_registry", [False, True])
async def test_the_service_syncs_only_when_asked(monkeypatch, sync_registry) -> None:
    sync_all = AsyncMock(return_value={})
    monkeypatch.setattr(DeviceSyncService, "sync_all", sync_all)

    with pytest.raises(_Stop):
        await service.PersistentFirmwareService.check_updates(
            _Session(), site_id=uuid4(), sync_registry=sync_registry
        )

    assert sync_all.await_count == (1 if sync_registry else 0)


async def test_a_system_caller_still_syncs_first(monkeypatch) -> None:
    sync_all = AsyncMock(return_value={})
    monkeypatch.setattr(DeviceSyncService, "sync_all", sync_all)

    with pytest.raises(_Stop):
        await service.PersistentFirmwareService.check_updates(_Session())

    assert sync_all.await_count == 1
