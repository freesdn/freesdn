# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1723: a staged change that the device refused says why, in the reply and in its row.

"controller rejected the change (MikroTikAPIError)" was all a person got, whatever RouterOS
had answered; and the same with OPNsense, Proxmox and a change FreeSDN itself cannot make.
What may never be in it: a secret of the change, or the text of a connection error, which
can hold a login.
"""

from __future__ import annotations

import importlib
import json
import pkgutil
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import HTTPException

import app.adapters
from app.adapters.exceptions import AdapterRefusedError, CapabilityNotSupportedError
from app.adapters.mikrotik.client import MikroTikClient
from app.adapters.opnsense.client import OPNsenseClient
from app.adapters.proxmox.client import ProxmoxApiError
from app.models.staging import AdapterPendingChange
from app.services import adapter_staging
from app.services.adapter_opnsense_ids import GatewayOpnsenseIdsService
from tests.services.gateway.test_staging_security import _make_change, _make_session

Answer = Callable[[httpx.Request], httpx.Response]


@pytest.fixture(autouse=True)
def _writes_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
    monkeypatch.setattr("app.adapters.opnsense.client._is_adapter_read_only", lambda: False)
    monkeypatch.setattr(
        adapter_staging.AdapterStagingService, "is_read_only", staticmethod(lambda: False)
    )


async def _applied(
    write: Any, **fields: Any
) -> tuple[AdapterPendingChange, HTTPException, str]:
    """The row, the reply and its text after a staged change whose applier is ``write``."""
    change, session = _make_change(status="pending"), _make_session()
    for name, value in fields.items():
        setattr(change, name, value)
    session.execute.return_value = MagicMock(scalar_one_or_none=MagicMock(return_value=change))

    async def _applier(row: Any) -> Any:
        return await write(row)

    with pytest.raises(HTTPException) as said:
        await adapter_staging.AdapterStagingService(session).apply_change(
            change.id, force=True, confirmed=True, applier=_applier
        )
    return change, said.value, f"{said.value.detail} {change.failure_reason}"


def _router(answer: Answer) -> MikroTikClient:
    client = MikroTikClient("192.0.2.1", "freesdn", "router-login-1", verify_ssl=False)
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1", transport=httpx.MockTransport(answer)
    )
    return client


def _no(status: int, detail: str | None) -> Answer:
    body = {"error": status, "message": "Bad Request"} | ({"detail": detail} if detail else {})
    return lambda _request: httpx.Response(status, json=body)


# ─── MikroTik ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("answer", "says", "status"),
    [
        (_no(400, "failure: already have such address"), "already have such address", 502),
        (_no(400, "no such item (4)"), "no such item (4)", 404),
        (_no(404, None), "the router has nothing with that id", 404),
    ],
    ids=["its own words", "unknown id", "unknown id without words"],
)
async def test_the_routers_reason_is_said(answer: Answer, says: str, status: int) -> None:
    client = _router(answer)
    change, reply, text = await _applied(
        lambda _row: client.put("/ip/address", {"address": "192.0.2.9/24"}, force=True)
    )
    assert (change.status, reply.status_code) == ("failed", status)
    assert says in str(reply.detail) and says in change.failure_reason
    assert "MikroTikAPIError" not in text


async def test_a_secret_of_the_change_is_not_in_the_routers_words() -> None:
    secret = "fsdn-test-ppp-secret-1"
    client = _router(_no(400, f"value of password not accepted: {secret}"))
    body = {"name": "u1", "password": secret}
    change, _reply, text = await _applied(
        lambda _row: client.add_ppp_secret(body, force=True), payload=dict(body)
    )
    assert change.status == "failed" and secret not in text
    assert "MikroTikAPIError" not in text


async def test_a_router_that_was_not_reached_shows_no_text_of_the_connection() -> None:
    def _down(request: httpx.Request) -> httpx.Response:
        login = "https://freesdn:router-login-1@192.0.2.1"
        raise httpx.ConnectError(f"{login} refused", request=request)

    client = _router(_down)
    _change, _reply, text = await _applied(
        lambda _row: client.put("/ip/address", {"address": "192.0.2.9/24"}, force=True)
    )
    assert "router-login-1" not in text and "192.0.2.1" not in text


# ─── OPNsense ────────────────────────────────────────────────────────────────


def _firewall(answer: Answer) -> OPNsenseClient:
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(answer)
    )
    return client


async def _ids_change(answer: Answer, feature: str) -> tuple[AdapterPendingChange, Any, str]:
    """A staged IDS change through its own applier and the real client."""
    svc = GatewayOpnsenseIdsService(SimpleNamespace())  # type: ignore[arg-type]
    svc._resolve_controller_or_gateway = AsyncMock()  # type: ignore[method-assign]
    svc._get_client = AsyncMock(return_value=_firewall(answer))  # type: ignore[method-assign]

    async def _write(row: Any) -> Any:
        return await svc.build_applier(row)(row)

    return await _applied(_write, feature=feature, operation="create", target_id="9999999")


@pytest.mark.parametrize("feature", ["opnsense.ids.rule_disable", "opnsense.ids.rule_enable"])
async def test_an_unknown_ids_rule_is_a_refusal_in_words(feature: str) -> None:
    """E1724: OPNsense answers an empty list and changes nothing. The row was kept as one
    whose outcome is unknown, for somebody to settle by hand."""
    change, reply, text = await _ids_change(lambda _r: httpx.Response(200, json=[]), feature)
    assert (change.status, reply.status_code) == ("failed", 404)
    assert "no installed IDS rule with SID 9999999" in str(reply.detail)
    assert "no installed IDS rule with SID 9999999" in change.failure_reason
    assert "outcome" not in text


async def test_an_ids_change_without_a_usable_answer_stays_unknown() -> None:
    """The other way round: a lost answer, or one that says nothing, is no refusal."""

    def _lost(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("no answer", request=request)

    for answer in (_lost, lambda _r: httpx.Response(200, json={})):
        change, _reply, _text = await _ids_change(answer, "opnsense.ids.rule_disable")
        assert change.status == "reconciliation_required"


async def test_a_plain_no_of_opnsense_is_said_in_words() -> None:
    client = _firewall(lambda _r: httpx.Response(200, json={"result": "failed"}))
    change, reply, text = await _applied(
        lambda _row: client.post("/api/unbound/settings/setSettings", {"x": "1"}, force=True)
    )
    assert change.status == "failed"
    assert "refused the change without saying why" in str(reply.detail)
    assert "OPNsenseAPIError" not in text


# ─── Proxmox, and a change FreeSDN cannot make ───────────────────────────────


@pytest.mark.parametrize(
    ("error", "says"),
    [
        (
            ProxmoxApiError(
                "API error 403: Permission check failed (/vms/100, VM.Audit)",
                403,
                missing_privilege="VM.Audit",
            ),
            "Permission check failed (/vms/100, VM.Audit)",
        ),
        (ProxmoxApiError("no such thing", 404), "HTTP 404"),
        (
            CapabilityNotSupportedError("OPNsense has no such button; nothing was changed"),
            "OPNsense has no such button; nothing was changed",
        ),
    ],
    ids=["privilege", "status", "not supported"],
)
async def test_the_other_refusals_have_words_too(error: Exception, says: str) -> None:
    change, reply, text = await _applied(AsyncMock(side_effect=error))
    assert change.status == "failed"
    assert says in str(reply.detail) and says in change.failure_reason
    assert type(error).__name__ not in text


# ─── who may speak ───────────────────────────────────────────────────────────

#: Every adapter error whose words reach the page. One is added here after a look at what
#: it says: a sentence of FreeSDN's, or what the device answered; never the text of a
#: connection error, never a whole answer, and nothing of a device that may be a proxy's.
MAY_SPEAK = {
    "app.adapters.exceptions.CapabilityNotSupportedError",
    "app.adapters.mikrotik.client.MikroTikAPIError",
    "app.adapters.omada.exceptions.OmadaApiError",
    "app.adapters.omada.exceptions.OmadaAuthorizationError",
    "app.adapters.omada.exceptions.OmadaNotFoundError",
    "app.adapters.omada.exceptions.OmadaProOnlyError",
    "app.adapters.omada.exceptions.OmadaSaidNoError",
    "app.adapters.omada.exceptions.OmadaUnsupportedEndpointError",
    "app.adapters.opnsense.client.OPNsenseAPIError",
    "app.adapters.proxmox.client.ProxmoxApiError",
    "app.adapters.unifi.exceptions.UniFiAPIError",
    "app.adapters.unifi.exceptions.UniFiNotOfferedError",
    "app.adapters.unifi.exceptions.UniFiRateLimitError",
}


def test_only_these_errors_speak() -> None:
    for found in pkgutil.walk_packages(app.adapters.__path__, "app.adapters."):
        importlib.import_module(found.name)
    speaking, seen, left = set(), set(), [Exception]
    while left:
        kind = left.pop()
        if kind in seen:
            continue
        seen.add(kind)
        left += kind.__subclasses__()
        if "refusal_words" in vars(kind) and kind.__module__.startswith("app.adapters."):
            speaking.add(f"{kind.__module__}.{kind.__qualname__}")
    assert speaking == MAY_SPEAK
    assert not issubclass(CapabilityNotSupportedError, AdapterRefusedError)


def test_a_proxys_page_is_not_repeated() -> None:
    from app.adapters.mikrotik.client import MikroTikAPIError

    error = MikroTikAPIError("HTTP 403: <html>login of the proxy</html>", error_code=403)
    assert error.refusal_words is None
    assert json.dumps(error.refusal_words) == "null"
