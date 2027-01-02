# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
A PBX that answers and refuses says why; a PBX that does not answer is a gateway error.

Found on the lab FreePBX 17 (2026-12-08): adding a queue member that is already in
the queue is answered by Asterisk with ``Response: Error`` and "Unable to add
interface: Already there". The adapter kept that reason, but the service wrapped it
in a generic ``VoIPError`` and the API answered 502 "PBX communication error", as if
the PBX could not be reached. The operator saw a broken connection where the PBX had
answered clearly. Now an AMI refusal is marked (``AMI_REFUSED``), the service raises
``PBXRefusedError`` with the PBX's own reason, and the five AMI write routes (originate,
hang up, transfer, queue member add and remove) answer 409 with it, as other adapters
do for a device's refusal. A refusal also no longer counts as a connection failure
for the PBX's circuit breaker.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.adapters.freepbx.adapter import AMI_REFUSED, FreePBXAdapter
from app.adapters.freepbx.ami_client import AMIMessage
from app.modules.voip import api
from app.modules.voip.schemas import QueueMemberRequest
from app.modules.voip.service import PBXRefusedError, VoIPError, VoIPService

ORG_ID = uuid4()
PBX_ID = uuid4()
ALREADY_THERE = "Unable to add interface: Already there"


class _Adapter:
    def __init__(self, result: AdapterResult) -> None:
        self.result = result

    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def queue_add_member(self, *_: Any, **__: Any) -> AdapterResult:
        return self.result

    async def queue_remove_member(self, *_: Any, **__: Any) -> AdapterResult:
        return self.result


def _service(monkeypatch: pytest.MonkeyPatch, result: AdapterResult) -> VoIPService:
    import app.modules.voip.service as service_module

    db = MagicMock()
    db.commit = AsyncMock()
    svc = VoIPService(db=db, organization_id=ORG_ID)
    pbx = SimpleNamespace(
        id=PBX_ID, name="lab-pbx", pbx_type="freepbx", last_seen=None, site_id=None
    )
    monkeypatch.setattr(svc, "get_pbx", AsyncMock(return_value=pbx))
    monkeypatch.setattr(svc, "get_pbx_for_write", AsyncMock(return_value=pbx))
    monkeypatch.setattr(svc, "_adapter_from_pbx", lambda _pbx: _Adapter(result))
    monkeypatch.setattr(service_module, "take_device_turn", AsyncMock())
    return svc


def _ami_error(message: str) -> AMIMessage:
    return AMIMessage(headers={"Response": "Error", "Message": message})


def test_an_ami_refusal_keeps_the_pbxs_reason_and_is_marked() -> None:
    pbx = FreePBXAdapter(host="pbx.invalid", username="u", password="p", read_only=False)
    result = pbx._ami_write_result(_ami_error(ALREADY_THERE), "added")
    assert not result.success
    assert result.error == ALREADY_THERE and result.error_code == AMI_REFUSED
    # Control characters cannot reach the operator; the reason is bounded.
    odd = pbx._ami_write_result(_ami_error("No\r\nsuch " + "x" * 400), "added")
    assert "\r" not in odd.error and "\n" not in odd.error and len(odd.error) <= 200


async def test_a_refused_call_control_action_does_not_open_the_breaker() -> None:
    pbx = FreePBXAdapter(host="pbx.invalid", username="u", password="p", read_only=False)
    pbx._ami.hangup = AsyncMock(return_value=_ami_error("No such channel"))  # type: ignore[method-assign]
    for _ in range(10):
        result = await pbx.hangup_call("PJSIP/7913-00000001", force=True)
        assert result.error_code == AMI_REFUSED and result.error == "No such channel"
    assert pbx._circuit.allow_request()


async def test_the_service_raises_the_refusal_as_such(monkeypatch: pytest.MonkeyPatch) -> None:
    refused = AdapterResult.fail(error=ALREADY_THERE, error_code=AMI_REFUSED)
    svc = _service(monkeypatch, refused)
    with pytest.raises(PBXRefusedError, match="Already there"):
        await svc.queue_add_member(PBX_ID, "fsdn-cassette", "PJSIP/7913", "member")

    broken = AdapterResult.fail(error="AMI connection lost")
    svc = _service(monkeypatch, broken)
    with pytest.raises(VoIPError) as caught:
        await svc.queue_remove_member(PBX_ID, "fsdn-cassette", "PJSIP/7913")
    assert not isinstance(caught.value, PBXRefusedError)


async def test_the_api_answers_409_with_the_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    user = SimpleNamespace(organization_id=ORG_ID, is_site_limited=False)
    body = QueueMemberRequest(queue_name="fsdn-cassette", interface="PJSIP/7913")

    refused = AdapterResult.fail(error=ALREADY_THERE, error_code=AMI_REFUSED)
    with pytest.raises(HTTPException) as caught:
        await api.queue_add_member(PBX_ID, body, user, _service(monkeypatch, refused))
    assert caught.value.status_code == 409
    assert caught.value.detail == f"The PBX refused it: {ALREADY_THERE}"

    broken = AdapterResult.fail(error="AMI connection lost")
    with pytest.raises(HTTPException) as caught:
        await api.queue_remove_member(PBX_ID, body, user, _service(monkeypatch, broken))
    assert caught.value.status_code == 502
    assert caught.value.detail == "PBX communication error"


@pytest.fixture(autouse=True)
def _read_only_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read-only mode refuses live device actions too (decided 2026-12-12), and the
    code default is on: these tests are about what happens once it is off."""
    import app.core.runtime_flags as runtime_flags

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)


async def test_a_read_only_refusal_from_the_pbx_adapter_stays_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """read-only mode switched on after the service's own
    check; the adapter refuses, and the service raised it as a PBX communication
    failure (a 502; Fabric's ORIGINATE_ERROR). It stays a read-only refusal (403)."""
    from app.adapters.exceptions import AdapterReadOnlyError
    from app.adapters.freepbx.adapter import READ_ONLY_REFUSED

    refused = AdapterResult.fail(
        error="Refusing queue add member: adapter is in read-only mode",
        error_code=READ_ONLY_REFUSED,
    )
    svc = _service(monkeypatch, refused)
    with pytest.raises(AdapterReadOnlyError):
        await svc.queue_add_member(PBX_ID, "fsdn-cassette", "PJSIP/7913", "member")


async def test_the_freepbx_adapter_marks_a_read_only_refusal() -> None:
    from app.adapters.freepbx.adapter import READ_ONLY_REFUSED

    pbx = FreePBXAdapter(host="pbx.invalid", username="u", password="p", read_only=True)
    result = await pbx.hangup_call("PJSIP/7913-00000001", force=True)
    assert not result.success and result.error_code == READ_ONLY_REFUSED
