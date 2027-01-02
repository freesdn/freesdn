# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
PBX call control leaves a durable audit record.

Originate, hang up and transfer used to stay live while ``ADAPTER_READ_ONLY``
was on (read-only mode refuses them since 2026-12-12). The camera live actions
(PTZ, patrols, two-way audio) each write an audit row; these wrote none.
Originate published a transient event-bus message, hang up and transfer nothing
at all, so the PBX actions that place real calls left no record of who did it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.modules.voip.service import VoIPService

ORG_ID = uuid4()
PBX_ID = uuid4()


@pytest.fixture(autouse=True)
def _read_only_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read-only mode refuses live device actions too (decided 2026-12-12), and the
    code default is on: these tests are about what happens once it is off."""
    import app.core.runtime_flags as runtime_flags

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)


class _Recorder:
    """Stands in for AuditService and keeps every log() call."""

    calls: list[dict[str, Any]] = []

    def __init__(self, db: Any) -> None:
        self.db = db

    async def log(self, **kwargs: Any) -> None:
        _Recorder.calls.append(kwargs)


class _Adapter:
    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def extension_channel(self, extension: str) -> str:
        return f"PJSIP/{extension}"

    async def originate_call(self, **_: Any) -> SimpleNamespace:
        return SimpleNamespace(success=True, data={"ActionID": "1"}, error=None)

    async def hangup_call(self, *_: Any, **__: Any) -> SimpleNamespace:
        return SimpleNamespace(success=True, data={}, error=None)

    async def transfer_call(self, *_: Any, **__: Any) -> SimpleNamespace:
        return SimpleNamespace(success=True, data={}, error=None)


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> VoIPService:
    import app.services.audit as audit_module

    _Recorder.calls = []
    monkeypatch.setattr(audit_module, "AuditService", _Recorder)
    db = MagicMock()
    db.commit = AsyncMock()
    db.rollback = AsyncMock()
    svc = VoIPService(db=db, organization_id=ORG_ID)
    pbx = SimpleNamespace(
        id=PBX_ID, name="main-pbx", pbx_type="freepbx", last_seen=None, site_id=None
    )
    monkeypatch.setattr(svc, "get_pbx", AsyncMock(return_value=pbx))
    monkeypatch.setattr(svc, "_adapter_from_pbx", lambda _pbx: _Adapter())
    return svc


def _only_call() -> dict[str, Any]:
    assert len(_Recorder.calls) == 1, _Recorder.calls
    call = _Recorder.calls[0]
    assert call["organization_id"] == ORG_ID
    assert call["resource_id"] == PBX_ID
    return call


async def test_originate_is_audited(service: VoIPService) -> None:
    await service.originate_call(PBX_ID, "1001", "5551234")
    call = _only_call()
    assert call["action"] == "call_originate"
    assert call["extra_metadata"]["destination"] == "5551234"
    assert call["extra_metadata"]["channel"] == "PJSIP/1001"


async def test_hangup_is_audited(service: VoIPService) -> None:
    await service.hangup_call(PBX_ID, "SIP/1001-00000001")
    call = _only_call()
    assert call["action"] == "call_hangup"
    assert call["extra_metadata"]["channel"] == "SIP/1001-00000001"


async def test_transfer_is_audited(service: VoIPService) -> None:
    await service.transfer_call(PBX_ID, "SIP/1001-00000001", "2002")
    call = _only_call()
    assert call["action"] == "call_transfer"
    assert call["extra_metadata"]["destination"] == "2002"


@pytest.mark.parametrize(
    ("action", "body"),
    [
        ("originate", {"extension": "1001", "destination": "5551234"}),
        ("hangup", {"channel": "PJSIP/1001-00000001"}),
        ("transfer", {"channel": "PJSIP/1001-00000001", "destination": "2002"}),
    ],
)
async def test_the_stored_record_says_who_and_from_where(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, action: str, body: dict[str, str]
) -> None:
    """E655: the record of a call placed, ended or moved named no user and no address.
    Through the real sign-in and route, as the row is stored."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from sqlalchemy import select

    from app.adapters import apply_context
    from app.core.middleware import setup_middleware
    from app.db.session import get_session
    from app.models.core import Site
    from app.models.security_audit import AuditLogRecord
    from app.modules.voip.api import pbx_router
    from app.modules.voip.models import PBX
    from tests.account_helpers import account, fresh_address, organization, signed_in, use_session

    monkeypatch.setattr(apply_context, "refuse_live_action_now", AsyncMock())
    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda _self, _pbx: _Adapter())
    org = await organization(db_session)
    site = Site(id=uuid4(), name="PBX site", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    pbx = PBX(
        id=uuid4(), site_id=site.id, name="main-pbx", pbx_type="freepbx", ip_address="192.0.2.30"
    )
    db_session.add(pbx)
    user = await account(db_session, org, "org_admin")
    use_session(db_session, monkeypatch)
    async with signed_in(user) as client:
        token = client.headers["Authorization"]

    # The application mounts a module's routes when it starts, which no test does.
    app = FastAPI()
    app.include_router(pbx_router)
    setup_middleware(app, enable_rate_limiting=False)

    async def _session() -> Any:
        yield db_session

    app.dependency_overrides[get_session] = _session
    address = fresh_address()
    transport = ASGITransport(app=app, client=(address, 41000))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        answer = await client.post(
            f"/pbx/{pbx.id}/call/{action}",
            json=body,
            headers={"Authorization": token, "X-Forwarded-For": "203.0.113.9"},
        )
    assert answer.status_code == 200, answer.text
    row = (
        await db_session.scalars(
            select(AuditLogRecord).where(AuditLogRecord.resource_id == str(pbx.id))
        )
    ).one()
    assert row.action == f"call_{action}"
    assert (row.organization_id, row.site_id) == (org.id, site.id)  # E1210
    assert (row.actor_id, row.actor_email) == (str(user.id), user.email)
    assert row.ip_address == address
    assert row.request_path == f"/pbx/{pbx.id}/call/{action}"


# A Local channel is a pair of halves named ";1" and ";2" (ring group and queue legs);
# the check took "Local/" and then refused every real Local channel for the ";".
LOCAL_HALF = "Local/7990@from-internal-0000000a;2"


async def test_a_local_channel_half_can_be_hung_up_and_transferred(
    service: VoIPService,
) -> None:
    await service.hangup_call(PBX_ID, LOCAL_HALF)
    assert _only_call()["extra_metadata"]["channel"] == LOCAL_HALF
    _Recorder.calls = []
    await service.transfer_call(PBX_ID, LOCAL_HALF, "7991")
    assert _only_call()["extra_metadata"]["channel"] == LOCAL_HALF


@pytest.mark.parametrize(
    "channel",
    [
        "PJSIP/7913-00000005\n",  # re.match let "$" match before a trailing newline
        "PJSIP/7913-00000005;",
        "Local/7990@from-internal-0000000a;3",
        "Local/7990@from-internal-0000000a;1;2",
        "Local/7990@from-internal-0000000a;1\r\nAction: Originate",
    ],
)
async def test_anything_after_a_channel_name_is_refused(service: VoIPService, channel: str) -> None:
    from app.modules.voip.service import VoIPError

    with pytest.raises(VoIPError):
        await service.hangup_call(PBX_ID, channel)
    with pytest.raises(VoIPError):
        await service.transfer_call(PBX_ID, channel, "7991")
    assert _Recorder.calls == []


async def test_a_destination_with_a_trailing_newline_is_refused(service: VoIPService) -> None:
    from app.modules.voip.service import VoIPError

    with pytest.raises(VoIPError):
        await service.transfer_call(PBX_ID, "PJSIP/7913-00000005", "7991\n")
    with pytest.raises(VoIPError):
        await service.originate_call(PBX_ID, "7913\n", "7991")
    assert _Recorder.calls == []


@pytest.mark.parametrize(
    ("channel", "ok"),
    [
        ("PJSIP/7913-00000005", True),
        (LOCAL_HALF, True),
        ("Local/7913@from-queue-0000002a;1", True),
        ("Local/7990@from-internal-0000000a;3", False),
        ("PJSIP/7913-00000005;1;2", False),
        ("PJSIP/7913-00000005\n", False),
    ],
)
def test_the_request_schemas_take_the_same_channels(channel: str, ok: bool) -> None:
    from pydantic import ValidationError

    from app.modules.voip.schemas import HangupCallRequest, TransferCallRequest

    for build in (
        lambda: HangupCallRequest(channel=channel),
        lambda: TransferCallRequest(channel=channel, destination="7991"),
    ):
        if ok:
            assert build().channel == channel
        else:
            with pytest.raises(ValidationError):
                build()


@pytest.mark.parametrize(
    "change", ["delete_pbx_extension", "delete_ring_group", "reboot_phone", "factory_reset_phone"]
)
async def test_a_record_of_a_change_names_its_site(monkeypatch, service, change) -> None:
    """E1210: with a site chosen, the Logs page left these out: the record had no site."""
    site_id = uuid4()
    here = SimpleNamespace(id=uuid4(), site_id=site_id, ip_address="192.0.2.31", name="here")
    row = SimpleNamespace(id=uuid4(), pbx_id=PBX_ID, group_number="600", deleted_at=None)
    found = SimpleNamespace(scalar_one_or_none=lambda: row)
    service.db.execute = AsyncMock(return_value=found)
    done = SimpleNamespace(success=True, message=None)
    monkeypatch.setattr(service, "_pbx_write", AsyncMock(return_value=(here, done)))
    monkeypatch.setattr(service, "get_phone_for_write", AsyncMock(return_value=here))
    monkeypatch.setattr(service, "_grandstream_client_for_phone", AsyncMock())
    # The phone refuses it: one it accepts is recorded by ``audited_device_action``.
    monkeypatch.setattr(service, "_phone_action", AsyncMock(return_value={"success": False}))
    monkeypatch.setattr(
        "app.modules.voip.service._voip_live_writes_blocked_now", AsyncMock(return_value=False)
    )

    args = (PBX_ID, "1001") if change == "delete_pbx_extension" else (uuid4(),)
    await getattr(service, change)(*args)

    (call,) = _Recorder.calls
    assert (call["organization_id"], call.get("site_id")) == (ORG_ID, site_id)
