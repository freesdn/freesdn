# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Proxmox adapter — replay against REAL recorded PVE payloads.

Record (lab cluster only): FREESDN_RECORD_FIXTURES=1 FREESDN_CASSETTE_DIR=<off-repo>
plus FREESDN_RECORD_HOST (a lab node; from the build host its labmgmt address 10.250.9.31)
and FREESDN_RECORD_USERNAME / _PASSWORD (an API token as ``user@realm!name`` and its
secret). Reads only. Absent: SKIP. Structural assertions.
"""

from __future__ import annotations

import pytest

from app.adapters.base import AdapterResult, DiscoveredDevice
from tests.adapters._cassette_adapter import cassette_adapter
from tests.fixtures_harness import use_cassette


async def _adapter():
    # Proxmox API token auth: username=user@realm!tokenid, password=secret.
    return await cassette_adapter(
        "proxmox",
        host="proxmox.invalid",
        username="replay@pam!replay",
        password="replay",
        port=8006,
        use_ssl=True,
        verify_ssl=False,
    )


@pytest.mark.asyncio
async def test_discover_devices_parses_real_payload() -> None:
    with use_cassette("proxmox/discover_devices", verify_ssl=False):
        async with await _adapter() as adapter:
            devices = await adapter.discover_devices()
    assert isinstance(devices, list)
    for d in devices:
        assert isinstance(d, DiscoveredDevice)
        assert d.device_type


@pytest.mark.parametrize(
    "cassette,method,args",
    [
        ("proxmox/get_all_vms", "get_all_vms", ()),
        # Ceph is a per-node read; the call without a node was a TypeError.
        ("proxmox/get_ceph_status", "get_ceph_status", ("pve1",)),
        ("proxmox/get_backup_jobs", "get_backup_jobs", ()),
        ("proxmox/get_ha_rules", "get_ha_rules", ()),
    ],
)
@pytest.mark.asyncio
async def test_reads_return_normalized(cassette: str, method: str, args: tuple) -> None:
    with use_cassette(cassette, verify_ssl=False):
        async with await _adapter() as adapter:
            result = await getattr(adapter, method)(*args)
    assert isinstance(result, AdapterResult)
    assert result.success, result.error
