# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A status pass reads an Omada controller's inventory once, not once per device (B35).

Each device's status lookup ran a full discovery: every site's device list read and
every device in it normalized, to find one. A 300-device controller made 300 list
reads (the HTTP cache absorbed some, not the work) and 90,000 normalizations a pass,
and each device then took its own database session and commit.

This runs the real pass body and the real Omada adapter against a counting client and
a counting session.
"""

from __future__ import annotations

import asyncio
import math
from collections import Counter
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.omada.adapter import OmadaAdapter
from app.core.device_breaker import CLOSED, controller_breaker
from app.core.device_slot import device_slots
from app.tasks import sync as sync_tasks


class _Client:
    """The two reads discovery makes, counted. Every third device is offline."""

    def __init__(self, count: int) -> None:
        self.calls: Counter[str] = Counter()
        self.rows = [
            {
                "mac": f"AA-BB-CC-00-{n // 256:02X}-{n % 256:02X}",
                "name": f"ap-{n}",
                "type": "ap",
                "model": "EAP650",
                "ip": f"10.0.{n // 256}.{n % 256}",
                "status": 0 if n % 3 == 2 else 1,
                "serialNumber": f"SN{n}",
            }
            for n in range(count)
        ]

    async def get_sites(self) -> list[dict[str, Any]]:
        self.calls["get_sites"] += 1
        return [{"siteId": "site-1", "name": "HQ"}]

    async def get_devices(self, _site_id: str) -> list[dict[str, Any]]:
        self.calls["get_devices"] += 1
        return [dict(row) for row in self.rows]


def _world(monkeypatch, count: int):
    ctrl = SimpleNamespace(
        id=uuid4(), host="192.0.2.50", controller_type="omada", connection_mode="local"
    )
    client = _Client(count)
    devices = [
        SimpleNamespace(
            id=uuid4(),
            controller=ctrl,
            controller_id=ctrl.id,
            mac_address=row["mac"].replace("-", ":"),
            serial_number=row["serialNumber"],
            external_id=None,
            discovery_data=None,
            site_id=None,
            name=row["name"],
            device_type="access_point",
            status="unknown",
            last_seen=None,
            ip_address=None,
            uptime_seconds=None,
        )
        for row in client.rows
    ]
    by_id = {d.id: d for d in devices}
    counts: Counter[str] = Counter()

    class _Result:
        def scalars(self):
            return SimpleNamespace(all=lambda: list(devices))

    class _Session:
        async def __aenter__(self):
            counts["sessions"] += 1
            return self

        async def __aexit__(self, *_exc):
            return False

        async def execute(self, _stmt):
            return _Result()

        async def get(self, _model, device_id):
            return by_id.get(device_id)

        async def commit(self):
            counts["commits"] += 1

    adapter = OmadaAdapter("192.0.2.50", "reader", "x")
    adapter._client = client

    async def _connect() -> bool:
        return True

    async def _disconnect() -> None:
        return None

    adapter.connect = _connect  # type: ignore[method-assign]
    adapter.disconnect = _disconnect  # type: ignore[method-assign]
    normalize = adapter._normalize_to_discovered

    def _counted(raw: dict) -> Any:
        counts["normalized"] += 1
        return normalize(raw)

    adapter._normalize_to_discovered = _counted  # type: ignore[method-assign]

    async def _acquire(*_a, **_k):
        return SimpleNamespace()

    async def _release(*_a, **_k):
        return None

    async def _announce(*_a, **kwargs):
        counts["announced"] += 1

    async def _org(*_a, **_k):
        return None

    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(sync_tasks, "build_adapter_for_controller", lambda _c: adapter)
    monkeypatch.setattr(sync_tasks, "publish_device_event", _announce)
    monkeypatch.setattr(sync_tasks, "org_id_for_site", _org)
    monkeypatch.setattr(controller_breaker, "peek", lambda _key: CLOSED)
    monkeypatch.setattr(device_slots, "acquire", _acquire)
    monkeypatch.setattr(device_slots, "arelease", _release)
    return client, devices, counts


@pytest.mark.parametrize("count", [30, 300])
def test_a_status_pass_reads_and_normalizes_the_inventory_once(monkeypatch, count):
    client, devices, counts = _world(monkeypatch, count)

    result = asyncio.run(sync_tasks._sync_all_device_statuses())

    assert result["devices_successful"] == count, result
    assert client.calls == Counter(get_sites=1, get_devices=1)
    assert counts["normalized"] == count, "each device normalized once, not once a lookup"
    # The pass's own read, then one session and one commit per batch of statuses.
    assert counts["commits"] == math.ceil(count / sync_tasks._STATUS_WRITE_BATCH)
    assert counts["sessions"] == 1 + counts["commits"]
    for n, device in enumerate(devices):
        assert str(device.status) == ("offline" if n % 3 == 2 else "online"), n
        assert device.ip_address == f"10.0.{n // 256}.{n % 256}"
    assert counts["announced"] == count, "every status changed from unknown"


def test_a_device_the_inventory_lacks_reads_unknown_as_before(monkeypatch):
    client, devices, _ = _world(monkeypatch, 4)
    del client.rows[1]

    asyncio.run(sync_tasks._sync_all_device_statuses())

    assert [str(d.status) for d in devices] == ["online", "unknown", "offline", "online"]


def test_a_device_reported_offline_was_not_seen_now(monkeypatch):
    """E237: a device its controller called offline showed "last seen just now"."""
    _client, devices, _ = _world(monkeypatch, 3)

    asyncio.run(sync_tasks._sync_all_device_statuses())

    assert [str(d.status) for d in devices] == ["online", "online", "offline"]
    assert devices[0].last_seen is not None
    assert devices[2].last_seen is None


def test_a_site_that_does_not_answer_leaves_its_devices_as_they_are(monkeypatch):
    """E231: a device on a site that could not be read went to "unknown" for as long as
    the site did not answer. Its status and its last seen stay, and the pass counts it as
    failed."""
    client, devices, _ = _world(monkeypatch, 2)

    async def _two_sites():
        return [{"siteId": "site-1", "name": "HQ"}, {"siteId": "site-2", "name": "Branch"}]

    async def _one_answers(site_id):
        if site_id == "site-2":
            raise TimeoutError("the site did not answer")
        return [dict(client.rows[0])]

    client.get_sites = _two_sites
    client.get_devices = _one_answers
    devices[1].status = "online"

    result = asyncio.run(sync_tasks._sync_all_device_statuses())

    assert [str(d.status) for d in devices] == ["online", "online"]
    assert devices[1].last_seen is None
    assert (result["devices_successful"], result["devices_failed"]) == (1, 1)
