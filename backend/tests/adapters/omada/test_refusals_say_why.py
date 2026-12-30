# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Why an Omada change failed reaches the person who applied it (E1638).

Lab 6.3.0.111, 2026-12-29: a port forwarding rule without its WAN port, a URL filter rule
without its source and a changed reboot schedule without its type were each refused by FreeSDN
with a clear reason, and a wrong PPSK profile by the controller. The page said "OmadaApiError".
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.omada import exceptions as omada
from app.models.staging import AdapterPendingChange
from app.services import adapter_staging
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_port_forwards_on_6_3 import _rule, fake  # noqa: F401
from tests.adapters.omada.test_profile_reads_on_6_3 import FakeProfilesController
from tests.adapters.omada.test_real_controller_semantics import SITE, _err
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install
from tests.services.gateway.test_staging_security import _make_change, _make_session

_PSK = "fsdn-test-psk-1"


async def _applied(write: Any) -> tuple[AdapterPendingChange, str]:
    change, session = _make_change(status="pending"), _make_session()
    session.execute.return_value = MagicMock(scalar_one_or_none=MagicMock(return_value=change))

    async def _applier(_change: Any) -> Any:
        return await write()

    with (
        patch.object(
            adapter_staging.AdapterStagingService, "is_read_only", staticmethod(lambda: False)
        ),
        pytest.raises(HTTPException) as said,
    ):
        await adapter_staging.AdapterStagingService(session).apply_change(
            change.id, force=True, applier=_applier
        )
    assert change.status == "failed"
    assert _PSK not in str(said.value.detail) and _PSK not in str(change.failure_reason)
    return change, str(said.value.detail)


async def test_a_rule_freesdn_did_not_send_says_what_it_lacks(fake: Any) -> None:  # noqa: F811
    client = (await _adapter())._client
    change, said = await _applied(
        lambda: client.create_port_forward(SITE, _rule(interfaceWanPortId=[]))
    )
    assert "names interfaceWanPortId" in change.failure_reason
    assert "names interfaceWanPortId" in said and "Nothing was sent" in said


async def test_the_controllers_no_is_told_by_its_code_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Refuses(FakeProfilesController):
        def write(self, method: str, path: str, body: Any) -> httpx.Response:
            return _err(-1001, f"key {_PSK} is too short\n")

    _install(monkeypatch, Refuses())  # type: ignore[arg-type]
    client = (await _adapter())._client
    change, said = await _applied(
        lambda: client.create_ppsk_profile(SITE, {"name": "p", "ppsks": [{"key": _PSK}]})
    )
    assert "it does not take the values that were sent, error -1001" in said
    assert "too short" not in said and "too short" not in change.failure_reason


@pytest.mark.parametrize(
    ("exc", "says"),
    [
        (omada.OmadaApiError("Device in use", error_code=-33605), "answer: error -33605"),
        (omada.OmadaApiError("The controller made rule 7 but did not keep: port"), "keep: port"),
        (omada.OmadaNotKeptError("The controller deleted X but still holds it."), "still holds"),
        (omada.OmadaUnsupportedEndpointError("x", error_code=-1600), "does not offer this"),
        (omada.OmadaProOnlyError("x", error_code=-44119), "on Omada Pro only"),
        (omada.OmadaAuthorizationError("x", error_code=-1003), "may not do this"),
    ],
    ids=["code", "not kept", "still there", "no such function", "pro", "rights"],
)
async def test_every_kind_of_no_has_words(exc: Exception, says: str) -> None:
    async def _write() -> None:
        raise exc

    _change, said = await _applied(_write)
    assert says in said
    assert "Omada" not in said.replace("Omada controller", "").replace("Omada Pro", "")


async def test_an_error_whose_text_freesdn_did_not_judge_stays_a_name() -> None:
    async def _write() -> None:
        raise omada.OmadaApiError(f"odd answer {_PSK}")

    change, _said = await _applied(_write)
    assert change.failure_reason == "OmadaApiError"


async def test_a_reason_that_may_hold_a_credential_is_hidden() -> None:
    async def _write() -> None:
        raise omada.OmadaApiError(f"Nothing was sent: password={_PSK}")

    await _applied(_write)
