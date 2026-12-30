# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense's host name and uptime come from system_information and system_time.

Lab OPNsense 26.7 (2026-12-06): ``GET /api/core/system/status`` answers only the notice
summary, ``{"metadata": {"system": {...}, "translations": {...}, "subsystems": []}}``,
with no ``name`` or ``uptime``. The health check (the gateway page's health read) and
``get_device_info`` took both from it, so the host name and uptime were always empty.
"""

from __future__ import annotations

import json

import httpx
import pytest_asyncio

from app.adapters.opnsense.adapter import OPNsenseAdapter

STATUS_26_7 = {
    "metadata": {
        "system": {"status": 2, "message": "No pending messages", "title": "System"},
        "translations": {"dialogTitle": "System Status", "dialogCloseButton": "Close"},
        "subsystems": [],
    }
}
ANSWERS = {
    "/api/core/system/status": STATUS_26_7,
    "/api/diagnostics/system/system_information": {
        "name": "fw1.example.test",
        "versions": ["OPNsense 26.7-amd64"],
        "updates": "",
    },
    "/api/diagnostics/system/system_time": {
        "uptime": "3 days, 01:02:03",
        "datetime": "Sun Dec 6 20:00:00 UTC 2026",
        "boottime": "Thu Dec 3 18:57:57 UTC 2026",
        "config": "Sun Dec 6 19:00:00 UTC 2026",
        "loadavg": "0.10, 0.12, 0.09",
    },
    "/api/routes/gateway/status": {"items": [], "status": "ok"},
    # As 26.7 answers it (lab, 2026-12-07): the version under ``product``, next to a
    # business edition's license, the last update check and the mirror.
    "/api/core/firmware/status": {
        "product": {
            "product_version": "26.7",
            "product_name": "OPNsense",
            "product_license": {"valid_to": "2027-12-31", "key": "LICENSE-KEY-NOT-SHOWN"},
            "product_mirror": "https://mirror.example.test/${SUBSCRIPTION}/",
            "product_check": {"upgrade_packages": [], "repository": "https://repo.example.test/"},
        },
        "status": "none",
        "status_msg": "There are no updates available on the selected mirror.",
    },
}


@pytest_asyncio.fixture
async def adapter():
    adapter = OPNsenseAdapter(host="192.0.2.55", username="k", password="s", verify_ssl=True)
    client = adapter._api
    seen: list[str] = []

    async def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        body = ANSWERS.get(request.url.path)
        return httpx.Response(404 if body is None else 200, json=body or {})

    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(respond)
    )
    adapter.seen = seen
    try:
        yield adapter
    finally:
        await adapter.disconnect()


async def test_health_check_names_the_box_and_its_uptime(adapter) -> None:
    result = await adapter.health_check()
    assert result.success, result.error
    assert result.data["reachable"] is True
    assert result.data["hostname"] == "fw1.example.test"
    assert result.data["uptime"] == "3 days, 01:02:03"
    assert result.data["gateways"] == {"items": [], "status": "ok"}
    assert "/api/core/system/status" not in adapter.seen


async def test_the_found_device_has_no_labels_of_a_dialog(adapter) -> None:
    """E1771: the device page listed "System Status" and "Close" among the firewall's data."""
    (found,) = await adapter.discover_devices()
    assert found.name == "fw1.example.test"
    assert found.raw_data["status"]["metadata"] == {
        "system": {"status": 2, "message": "No pending messages", "title": "System"},
        "subsystems": [],
    }


async def test_device_info_names_the_box(adapter) -> None:
    result = await adapter.get_device_info("fw1")
    assert result.success, result.error
    assert result.data["hostname"] == "fw1.example.test"
    assert result.data["version"] == "26.7"
    assert result.data["system"] == STATUS_26_7


async def test_device_info_passes_on_no_license_check_or_mirror(adapter) -> None:
    result = await adapter.get_device_info("fw1")
    assert result.success, result.error
    sent = json.dumps(result.data)
    for kept_back in ("LICENSE-KEY-NOT-SHOWN", "product_license", "repo.example.test", "mirror"):
        assert kept_back not in sent
    assert result.data["firmware"]["current_version"] == "26.7"


async def test_device_info_reads_the_version_of_an_older_answer(adapter) -> None:
    """Before the product block, the version was at the top level."""
    old = ANSWERS["/api/core/firmware/status"]
    ANSWERS["/api/core/firmware/status"] = {"product_version": "24.1"}
    try:
        result = await adapter.get_device_info("fw1")
    finally:
        ANSWERS["/api/core/firmware/status"] = old
    assert result.success, result.error
    assert result.data["version"] == "24.1"
    assert result.data["firmware"] is None


async def test_no_name_is_no_host_name_not_a_failure(adapter) -> None:
    ANSWERS_BACKUP = dict(ANSWERS)
    try:
        ANSWERS["/api/diagnostics/system/system_information"] = {"versions": []}
        ANSWERS["/api/diagnostics/system/system_time"] = {}
        health = await adapter.health_check()
        info = await adapter.get_device_info("fw1")
    finally:
        ANSWERS.clear()
        ANSWERS.update(ANSWERS_BACKUP)
    assert health.success and health.data["hostname"] == "" and health.data["uptime"] == ""
    assert info.success and info.data["hostname"] is None
