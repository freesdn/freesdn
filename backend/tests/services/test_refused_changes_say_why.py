# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1723: a staged change that the device refused says why, in the reply and in its row.

"controller rejected the change (MikroTikAPIError)" was all a person got, whatever RouterOS
had answered; and the same with OPNsense, Proxmox and a change FreeSDN itself cannot make,
and still with OpenWrt and TrueNAS (E1805).
What may never be in it: a secret of the change, or the text of a connection error, which
can hold a login.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import pkgutil
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import HTTPException

import app.adapters
from app.adapters.apply_context import apply_window, count_device_write
from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterRefusedError, CapabilityNotSupportedError
from app.adapters.mikrotik.client import MikroTikClient
from app.adapters.omada.exceptions import OmadaNotFoundError, OmadaUnsupportedEndpointError
from app.adapters.openwrt.client import OpenWRTAPIError
from app.adapters.opnsense.client import OPNsenseClient, OPNsenseRefusedError
from app.adapters.pfsense.client import PfSenseRefusedError
from app.adapters.proxmox.client import ProxmoxApiError
from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.client import TrueNASAPIError
from app.adapters.truenas.ws_client import TrueNASWSClient
from app.adapters.unifi.exceptions import UniFiNotOfferedError
from app.core.logging import ColoredFormatter, JSONLogFormatter
from app.models.staging import AdapterPendingChange
from app.services import adapter_staging
from app.services.adapter_opnsense_ids import GatewayOpnsenseIdsService
from tests.adapters.test_truenas_ws_client import FakeWS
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
        # E1805: these two still gave the name of their class.
        (OpenWRTAPIError("INVALID_ARGUMENT", code=2), "the router's answer: INVALID_ARGUMENT"),
        (OpenWRTAPIError("Interface 'guest' not found", code=4), "Interface 'guest' not found"),
        (
            TrueNASAPIError("TrueNAS /_upload rejected the request: 413", status_code=413),
            "TrueNAS refused it with HTTP 413",
        ),
    ],
    ids=["privilege", "status", "not supported", "ubus", "own sentence", "upload"],
)
async def test_the_other_refusals_have_words_too(error: Exception, says: str) -> None:
    change, reply, text = await _applied(AsyncMock(side_effect=error))
    assert change.status == "failed"
    assert says in str(reply.detail) and says in change.failure_reason
    assert type(error).__name__ not in text


# ─── TrueNAS (E1805) ─────────────────────────────────────────────────────────


def _nas(*answers: dict[str, Any]) -> TrueNASWSClient:
    """A TrueNAS that gives these JSON-RPC answers, one after another."""
    client = TrueNASWSClient(host="192.0.2.9", username="freesdn", api_key="1-nas-key")
    client._ws = FakeWS(
        [json.dumps({"jsonrpc": "2.0", "id": n, **said}) for n, said in enumerate(answers, 1)]
    )
    return client


async def test_the_reason_of_truenas_is_said() -> None:
    reason = "[EEXIST] pool_dataset_create.name:\n  tank/cams already exists"
    error = {"code": -32001, "message": "Method call error", "data": {"reason": reason}}
    nas = _nas({"error": error})
    change, reply, text = await _applied(lambda _row: nas.create_dataset("tank/cams"))
    says = "TrueNAS's answer: [EEXIST] pool_dataset_create.name: tank/cams already exists"
    assert change.status == "failed"
    assert says in str(reply.detail) and says in change.failure_reason
    assert "TrueNASAPIError" not in text and "nas-key" not in text


async def test_the_reason_of_a_job_of_truenas_is_said() -> None:
    failed = {"id": 7, "state": "FAILED", "error": "[EBUSY] a scrub is already running"}
    nas = _nas({"result": 7}, {"result": [failed]})
    change, reply, text = await _applied(lambda _row: nas.start_scrub("tank"))
    assert change.status == "failed"
    assert "[EBUSY] a scrub is already running" in str(reply.detail)
    assert "[EBUSY] a scrub is already running" in change.failure_reason
    assert "TrueNASAPIError" not in text


@pytest.mark.parametrize("what", ["upload", "pool"])
async def test_a_file_or_a_pool_that_truenas_did_not_make_has_a_reason(what: str) -> None:
    adapter = TrueNASAdapter.__new__(TrueNASAdapter)
    failed = {"state": "FAILED", "error": "[ENOSPC] No space left", "exception": "Traceback"}
    adapter._api = MagicMock(
        spec=TrueNASWSClient,
        upload_blob=AsyncMock(return_value=8),
        create_pool=AsyncMock(return_value=8),
        job_wait=AsyncMock(return_value=failed),
        unused_disks=AsyncMock(return_value=[{"name": "sda", "size": 1, "serial": "a"}]),
        list_pools=AsyncMock(return_value=[]),
    )
    adapter._transport = "ws"
    with apply_window(), pytest.raises(TrueNASAPIError) as said:
        if what == "upload":
            await adapter.upload_file(
                dataset_path="/mnt/tank/cams", filename="a.jpg", blob=b"x", force=True
            )
        else:
            await adapter.create_pool(name="tank", layout="STRIPE", disks=["sda"], force=True)
    assert said.value.refusal_words == "TrueNAS's answer: [ENOSPC] No space left"


async def test_a_job_that_ends_badly_after_its_write_says_why_too() -> None:
    """E1810: TrueNAS had taken the write that started the job, so the change is one to check
    on the device. Its reason was lost: "Write acknowledgement or readback did not verify"."""
    async def write(_row: Any) -> None:
        await count_device_write(asyncio.sleep(0))
        raise TrueNASAPIError("the job ended", reason="[ENOSPC] No space left on tank")

    change, reply, text = await _applied(write)
    assert change.status == "reconciliation_required"
    for said in (str(reply.detail), change.failure_reason):
        assert "may already have taken effect" in said
        assert said.endswith("TrueNAS's answer: [ENOSPC] No space left on tank")
    assert "TrueNASAPIError" not in text


@pytest.mark.parametrize(
    "later",
    [
        OmadaNotFoundError("the SSID is not in the list"),
        OmadaUnsupportedEndpointError("-1600"),
        UniFiNotOfferedError("501"),
        OPNsenseRefusedError("Not found", "It has no such rule, so nothing was changed."),
    ],
    ids=lambda error: type(error).__name__,
)
async def test_a_step_after_a_write_never_says_that_nothing_was_changed(later: Exception) -> None:
    """E1820: Omada took the change of an SSID, and the read after it did not list the SSID: "It
    may already have taken effect. [...] nothing was changed", which reads as safe to repeat."""

    async def write(_row: Any) -> None:
        await count_device_write(asyncio.sleep(0))
        raise later

    change, reply, text = await _applied(write)
    assert change.status == "reconciliation_required"
    for said in (str(reply.detail), change.failure_reason):
        assert "may already have taken effect" in said and "Reconcile the device" in said
    assert "nothing was" not in text.lower()


async def test_a_refusal_never_repeats_a_secret_of_the_change() -> None:
    """E1823: nothing was written here, and the device's reason was kept as it came."""

    async def write(_row: Any) -> None:
        raise PfSenseRefusedError("The pre-shared key correct-horse-9 is used by another peer")

    change, _reply, text = await _applied(write, payload={"psk": "correct-horse-9"})
    assert change.status == "failed" and "is used by another peer" in text
    assert "correct-horse-9" not in text


async def test_a_devices_own_reason_is_told_after_a_write_without_the_changes_secret() -> None:
    """E1823: pfSense's reason was lost there, and OPNsense's was not cleaned of a secret."""

    async def write(_row: Any) -> None:
        await count_device_write(asyncio.sleep(0))
        raise PfSenseRefusedError("The pre-shared key correct-horse-9 is used by another peer")

    change, _reply, text = await _applied(write, payload={"psk": "correct-horse-9"})
    assert change.status == "reconciliation_required"
    assert "The last step failed: The pre-shared key" in change.failure_reason
    assert "is used by another peer" in change.failure_reason
    assert "correct-horse-9" not in text


@pytest.mark.parametrize("kind", ["result", "serialized", "http"])
async def test_a_refusal_that_is_returned_hides_the_changes_secret_too(kind: str) -> None:
    """E1838: only the words of an error that was raised were masked."""
    words = "The pre-shared key correct-horse-9 is used by another peer"

    async def write(_row: Any) -> Any:
        if kind == "http":
            raise HTTPException(502, detail=words)
        no = AdapterResult.fail(words, error_code="CONFLICT", message=words)
        return no.to_dict() if kind == "serialized" else no

    change, _reply, text = await _applied(write, payload={"psk": "correct-horse-9"})
    assert change.status == "failed" and text.count("is used by another peer") == 2
    assert "correct-horse-9" not in text


async def test_a_failed_result_given_back_to_its_caller_hides_the_secret() -> None:
    """E1838: a route that writes at once reads the result itself, not the row."""
    no = AdapterResult.fail("The pre-shared key correct-horse-9 is used by another peer")

    async def write(_row: Any) -> Any:
        return no

    await _applied(write, payload={"psk": "correct-horse-9"})
    assert no.error and "is used by another peer" in no.error
    assert "correct-horse-9" not in no.error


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
    "app.adapters.openwrt.client.OpenWRTAPIError",
    "app.adapters.opnsense.client.OPNsenseAPIError",
    "app.adapters.proxmox.client.ProxmoxApiError",
    "app.adapters.truenas.client.TrueNASAPIError",
    "app.adapters.truenas.client.TrueNASLoginLimitError",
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


@pytest.mark.parametrize(
    ("secret", "kept"),
    [("a-long-preshared-key", "invalid value ***"), ("s3x", "MikroTikAPIError")],
    ids=["long", "short"],
)
async def test_the_server_log_holds_no_secret_of_the_change(
    secret: str, kept: str, caplog: pytest.LogCaptureFixture
) -> None:
    """E1842: the reply and the row hid it, and the traceback in the log showed it."""
    router = _router(_no(400, f"invalid value {secret}"))
    await _applied(
        lambda _row: router.add_wireguard_peer({"preshared-key": secret}, force=True),
        payload={"preshared-key": secret},
    )

    assert "apply_change failed for change=" in caplog.text
    assert "Traceback (most recent call last)" in caplog.text
    assert secret not in caplog.text
    assert kept in caplog.text


def test_a_proxys_page_is_not_repeated() -> None:
    from app.adapters.mikrotik.client import MikroTikAPIError

    error = MikroTikAPIError("HTTP 403: <html>login of the proxy</html>", error_code=403)
    assert error.refusal_words is None
    assert json.dumps(error.refusal_words) == "null"


@pytest.mark.parametrize("production", [True, False], ids=["json", "colored"])
@pytest.mark.parametrize(
    ("secret", "kept"),
    [("a-long-preshared-key", "invalid value ***"), ("s3x", "adapter line")],
    ids=["long", "short"],
)
async def test_a_line_that_an_adapter_logs_holds_no_secret_of_the_change(
    production: bool, secret: str, kept: str
) -> None:
    """E1853: an adapter logs a refusal itself, on several write paths with the traceback,
    and only the lines of the staged change were masked. Also in a task or a thread of it."""
    lines: list[str] = []
    handler = logging.Handler()
    handler.setFormatter(JSONLogFormatter() if production else ColoredFormatter())
    handler.emit = lambda record: lines.append(handler.format(record))  # type: ignore[method-assign]
    log = logging.getLogger("app.adapters.for_this_test")
    log.addHandler(handler)

    async def write(_row: Any) -> Any:
        no = f"invalid value {secret}"
        log.warning("adapter line")
        log.warning("refused: %s", no, extra={"answer": {"text": no}})
        await asyncio.to_thread(log.error, "in a thread: %s", no)
        await asyncio.create_task(_logs(log, no))
        return AdapterResult.fail(no)

    try:
        await _applied(write, payload={"psk": secret})
        during = "\n".join(lines)
        log.warning("after the change: %s", secret)
    finally:
        log.removeHandler(handler)
    assert len(lines) == 5
    assert secret not in during and kept in during
    assert "ValueError" in during
    assert secret in lines[-1]


async def _logs(log: logging.Logger, text: str) -> None:
    try:
        raise ValueError(text)
    except ValueError:
        log.exception("in a task")
