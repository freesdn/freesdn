# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1729: an Omada change that names nothing, or too little, says so.

Seen on the lab's controller 6.3.0.111 (2026-12-29): a staged Wi-Fi change without a field its
applier reads ended in "KeyError", one with an unknown id in "OmadaNotFoundError", and the
locate command for an access point the controller does not have in "outcome unknown". The
deletes are in ``tests/adapters/omada/test_deletes_read_back_on_6_3.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.exceptions import OmadaNotFoundError, OmadaTimeoutError
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_omada_bulk import GatewayBulkService
from app.services.adapter_omada_firmware import GatewayFirmwareService
from app.services.adapter_omada_hotspot import GatewayHotspotService
from app.services.adapter_omada_system import GatewaySystemService
from app.services.adapter_omada_wifi import GatewayWifiService
from tests.services.test_refused_changes_say_why import _applied

pytestmark = pytest.mark.usefixtures("_writes_allowed")

MAC = "02-00-00-00-53-09"


@pytest.fixture
def _writes_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.services.adapter_staging.AdapterStagingService.is_read_only",
        staticmethod(lambda: False),
    )


def _service(cls: type[GatewayServiceBase], client: Any) -> Any:
    svc: Any = cls(SimpleNamespace())  # type: ignore[arg-type]
    ctrl = SimpleNamespace(id=uuid4(), site_id=uuid4(), site_mappings={}, controller_type="omada")
    svc._get_controller = AsyncMock(return_value=ctrl)
    svc._get_client = AsyncMock(return_value=client)
    svc._omada_site_of_change = AsyncMock(return_value="s1")
    svc._client_method = lambda _ctrl, _client, name: getattr(client, name)
    return svc


SHORT = [
    (GatewayWifiService, "wifi.wlan_group.advanced", "update", {"name": "x"}, "wlan_id, config"),
    (GatewayWifiService, "wifi.ssid.advanced", "update", {"wlan_id": "w"}, "ssid_id, config"),
    (GatewayWifiService, "wifi.ssid.mac_filter", "update", {"wlan_id": "w"}, "ssid_id, config"),
    (GatewayWifiService, "wifi.radio_6ghz", "update", {"mac": MAC}, "config"),
    (GatewayWifiService, "wifi.locate_ap", "create", {}, "mac"),
    (GatewayWifiService, "wifi.walled_garden", "create", {"url": "example.org"}, "portal_id"),
    (GatewayHotspotService, "hotspot.sms_gateway.test", "create", {"message": "x"}, "recipient"),
    (GatewayBulkService, "bulk.client.block", "create", {}, "macs"),
    (GatewayFirmwareService, "firmware.upgrade", "create", {"mac": MAC}, "device_mac"),
    (GatewaySystemService, "system.smtp.test", "create", {}, "recipient"),
]


@pytest.mark.parametrize(("cls", "feature", "operation", "payload", "missing"), SHORT)
async def test_a_change_without_a_field_it_needs_names_that_field(
    cls: type[GatewayServiceBase],
    feature: str,
    operation: str,
    payload: dict[str, Any],
    missing: str,
) -> None:
    client = AsyncMock()
    svc = _service(cls, client)
    with pytest.raises(HTTPException) as caught:
        svc.prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id="t-1"
        )
    assert caught.value.status_code == 400
    assert f"needs {missing} in its payload; nothing was staged" in caught.value.detail

    async def _write(row: Any) -> Any:  # one that an earlier version staged
        return await svc.build_applier(row)(row)

    change, reply, text = await _applied(
        _write, feature=feature, operation=operation, payload=payload, target_id="t-1"
    )
    assert (change.status, reply.status_code) == ("failed", 400)
    assert f"needs {missing} in its payload; nothing was sent" in str(reply.detail)
    assert "KeyError" not in text
    assert client.mock_calls == []


async def test_an_id_the_controller_does_not_have_is_said_in_words() -> None:
    why = OmadaNotFoundError("WireGuard peer 0123 not found", adapter_id="omada")
    change, reply, text = await _applied(AsyncMock(side_effect=why))
    assert (change.status, reply.status_code) == ("failed", 404)
    assert "has no such entry; nothing was changed" in str(reply.detail)
    assert "OmadaNotFoundError" not in text


def _located(rows: list[dict[str, Any]], answer: Any) -> tuple[Any, list[tuple[str, str]]]:
    """The real client, on a site that lists ``rows``; ``answer`` is that to the command."""
    client: Any = OmadaApiClient.__new__(OmadaApiClient)
    asked: list[tuple[str, str]] = []

    async def _rows(_site: str, *, fresh: bool = False, counted: Any = None) -> Any:
        return rows

    async def _request(method: str, path: str, **_kw: Any) -> Any:
        asked.append((method, path))
        if isinstance(answer, Exception):
            raise answer
        return answer

    client.get_devices, client._request = _rows, _request
    return client, asked


async def _locate(client: Any) -> Any:
    svc = _service(GatewayWifiService, client)

    async def _write(row: Any) -> Any:
        return await svc.build_applier(row)(row)

    return await _applied(
        _write, feature="wifi.locate_ap", operation="create", payload={"mac": MAC}
    )


async def test_an_access_point_the_site_does_not_have_is_not_asked_to_blink() -> None:
    client, asked = _located([{"mac": "02-00-00-00-53-01"}], {})
    change, reply, _text = await _locate(client)
    assert (change.status, reply.status_code) == ("failed", 404)
    assert "has no such entry" in change.failure_reason
    assert asked == []


async def test_a_lost_answer_to_the_command_stays_unknown() -> None:
    lost = OmadaTimeoutError("no answer")
    lost.__cause__ = httpx.ReadTimeout("no answer")
    client, asked = _located([{"mac": MAC}], lost)
    change, _reply, _text = await _locate(client)
    assert change.status == "reconciliation_required"
    assert asked == [("POST", f"/sites/s1/cmd/devices/{MAC}/locate")]
