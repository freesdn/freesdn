# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""TrueNAS adapter against REAL recorded JSON-RPC (WebSocket) traffic.

TrueNAS 25.04 and later answer only JSON-RPC over ``wss://<host>/api/current``; the
older HTTP cassettes (test_truenas_cassette.py) cannot record it. Recorded on the lab
TrueNAS (VM 1055, Community Edition 25.10.8) with the API key of the lab user::

    FREESDN_RECORD_FIXTURES=1 FREESDN_CASSETTE_DIR=<off-repo> FREESDN_RECORD_HOST=10.250.0.15
    FREESDN_RECORD_USERNAME=freesdn FREESDN_RECORD_PASSWORD=<the key, from the environment>

Absent cassettes skip. Writes go only to the lab VM, never to a real TrueNAS.
"""

from __future__ import annotations

from app.adapters.base import AdapterResult, DiscoveredDevice
from app.adapters.truenas.models import Dataset, Disk, Pool, Snapshot, SystemInfo
from tests.adapters._cassette_adapter import cassette_adapter
from tests.fixtures_harness.ws_cassette import use_ws_cassette


async def _adapter():
    return await cassette_adapter(
        "truenas",
        host="truenas.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )


async def test_every_read_parses_the_real_replies() -> None:
    with use_ws_cassette("truenas/ws_reads"):
        adapter = await _adapter()
        # the probe opens its own session and closes it (the controller test)
        probe = await adapter.test_connection()
        await adapter.connect()
        try:
            assert adapter._transport == "ws"
            devices = await adapter.discover_devices()
            status = await adapter.get_device_status("")  # one appliance; the id is unused
            info = await adapter.get_system_info_model()
            pools = await adapter.get_pools()
            datasets = await adapter.get_datasets()
            snapshots = await adapter.get_snapshots()
            disks = await adapter.get_disks()
            alerts = await adapter.get_alerts()
            temps = await adapter.get_disk_temperatures()
            services = await adapter.get_services()
            protection = await adapter.get_data_protection()
        finally:
            await adapter.disconnect()

    assert isinstance(probe, AdapterResult) and probe.success, probe.error
    assert devices and all(isinstance(d, DiscoveredDevice) and d.device_type for d in devices)
    assert status.get("status") not in ("auth_failed", "unreachable", "error"), status
    assert isinstance(info, SystemInfo) and info.version
    assert all(isinstance(p, Pool) and p.name for p in pools)
    assert all(isinstance(d, Dataset) and d.id for d in datasets)
    assert all(isinstance(s, Snapshot) for s in snapshots)
    assert all(s.created_at for s in snapshots)
    # the lab VM has a boot disk and four data disks
    assert len(disks) >= 2 and all(isinstance(d, Disk) and d.name for d in disks)
    assert any((d.size or 0) > 0 for d in disks)
    assert isinstance(alerts, list) and isinstance(temps, dict)
    assert services and all(s.get("service") for s in services)
    assert set(protection) == {"snapshot_tasks", "replication", "cloudsync"}
