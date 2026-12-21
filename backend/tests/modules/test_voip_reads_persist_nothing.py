# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""S3-4: a PBX read through ``VoIPService._with_adapter`` (the
Fabric ``voip.pbx.active_calls`` operation is ``write=False``) committed the PBX's
last_seen, and with it anything pending in the caller's session. A read persists
nothing; a live write still records that the PBX answered.
the SIP secret read for a phone push needs write access but is a read, and the PBX
dashboard GET committed last_seen of its own."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import app.modules.voip.service as voip_service
from app.modules.voip.service import VoIPService


def _service(monkeypatch) -> tuple[VoIPService, Any]:
    svc = VoIPService.__new__(VoIPService)
    svc.db = MagicMock()
    svc.db.commit = AsyncMock()
    pbx = SimpleNamespace(pbx_type="freepbx", name="pbx", last_seen=None)
    svc.get_pbx = AsyncMock(return_value=pbx)  # type: ignore[method-assign]
    svc.get_pbx_for_write = AsyncMock(return_value=pbx)  # type: ignore[method-assign]
    adapter = MagicMock()
    adapter.connect = AsyncMock()
    adapter.disconnect = AsyncMock()
    svc._adapter_from_pbx = lambda _pbx: adapter  # type: ignore[method-assign]
    monkeypatch.setattr(voip_service, "take_device_turn", AsyncMock())
    monkeypatch.setattr(voip_service, "pbx_slot_key", lambda _pbx: "pbx")
    return svc, pbx


async def _calls(_adapter: Any, _pbx: Any) -> dict[str, Any]:
    return {"calls": []}


async def test_a_pbx_read_persists_nothing(monkeypatch) -> None:
    svc, pbx = _service(monkeypatch)
    assert await svc._with_adapter(uuid4(), "get_active_calls", _calls) == {"calls": []}
    svc.db.commit.assert_not_awaited()
    assert pbx.last_seen is None


async def test_a_sip_secret_read_needs_write_access_and_persists_nothing(monkeypatch) -> None:
    svc, pbx = _service(monkeypatch)
    await svc._with_adapter(uuid4(), "read_extension_secret", _calls)
    svc.get_pbx_for_write.assert_awaited_once()
    svc.get_pbx.assert_not_awaited()
    svc.db.commit.assert_not_awaited()
    assert pbx.last_seen is None


async def test_the_pbx_dashboard_persists_nothing(monkeypatch) -> None:
    svc, pbx = _service(monkeypatch)
    pbx.id, pbx.ip_address, pbx.api_port, pbx.sip_port, pbx.settings = uuid4(), "", 0, 0, {}
    rows = MagicMock()
    rows.scalar_one.return_value = 0
    rows.scalars.return_value.all.return_value = []
    rows.one.return_value = SimpleNamespace(total=0, unread=0)
    svc.db.execute = AsyncMock(return_value=rows)
    adapter = svc._adapter_from_pbx(pbx)
    adapter.ami.connected = False
    adapter.ari.connected = False
    adapter.rest.api_available = False
    adapter.ami.get_version = AsyncMock(return_value="21.0")
    for name in ("list_trunks", "list_queues", "list_ivrs", "list_dids", "list_voicemail_boxes"):
        setattr(adapter, name, AsyncMock(return_value=SimpleNamespace(success=False, data=None)))

    dashboard = await svc.get_pbx_dashboard(pbx.id)

    assert dashboard["asterisk_version"] == "21.0"
    svc.db.commit.assert_not_awaited()
    assert pbx.last_seen is None


async def test_a_live_pbx_write_records_that_the_pbx_answered(monkeypatch) -> None:
    svc, pbx = _service(monkeypatch)
    await svc._with_adapter(uuid4(), "reload_config", _calls)
    svc.db.commit.assert_awaited_once()
    assert pbx.last_seen is not None
