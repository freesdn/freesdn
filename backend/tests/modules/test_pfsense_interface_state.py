# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E530: a pfSense interface has the state, name, MAC and counters pfSense gives it.

pfSense answers two lists: ``/interfaces``, the configuration, and ``/status/interfaces``
with the rest, under the interface's id. The sync and the live table read the first
alone: every interface was imported as down, without a name or a MAC address, and the
live table had no state, MAC or counters. The rows below have the lab pfSense's keys
(CE 2.8.1, pfREST 2.11.1).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.modules.gateway.api import dashboard_api
from app.modules.gateway.models import ImportedInterface
from app.modules.gateway.services import sync_service
from app.modules.gateway.services.sync_service import SyncService
from tests.modules.test_gateway_sync_vendor_values import _Adapter, _gateway, _rows
from tests.modules.test_gateway_unsupported_reads import _pfsense, _service


def _config(ident: str, device: str, descr: str) -> dict[str, Any]:
    return {
        "id": ident,
        "if": device,
        "enable": True,
        "descr": descr,
        "mtu": None,
        "typev4": "static",
        "ipaddr": "192.0.2.1",
        "subnet": 24,
    }


def _state(position: int, ident: str, device: str, status: str) -> dict[str, Any]:
    return {
        "id": position,
        "name": ident,
        "descr": ident.upper(),
        "hwif": device,
        "macaddr": f"aa:bb:cc:00:10:0{position}",
        "mtu": "1500",
        "enable": True,
        "status": status,
        "subnet": "255.255.255.0",
        "inbytes": 1000 + position,
        "outbytes": 2000 + position,
        "inpkts": 10,
        "outpkts": 20,
        "inerrs": 0,
        "outerrs": 0,
        "collisions": 0,
    }


#: opt2 is in the configuration only.
ANSWER = {
    "interfaces": [
        _config("wan", "vtnet0", "WAN"),
        _config("lan", "vtnet1", "LAN"),
        _config("opt1", "vtnet2", ""),
        _config("opt2", "vtnet3", "NEW"),
    ],
    # In another order than the configuration, as nothing promises the same one.
    "statistics": [
        _state(0, "lan", "vtnet1", "up"),
        _state(1, "wan", "vtnet0", "up"),
        _state(2, "opt1", "vtnet2", "no carrier"),
    ],
}


async def test_the_sync_stores_what_both_lists_say(db_session, monkeypatch) -> None:
    gw = await _gateway(db_session, "pfsense")
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: _Adapter(interfaces=ANSWER))
    result = await SyncService(db_session).sync_gateway(gw.id)
    assert (result["status"], result["synced"]["interfaces"]) == ("success", 4)

    rows = {row.external_id: row for row in await _rows(db_session, ImportedInterface, gw)}
    assert {key: (row.name, row.is_up, row.mac_address, row.mtu) for key, row in rows.items()} == {
        "vtnet0": ("WAN", True, "aa:bb:cc:00:10:01", 1500),
        "vtnet1": ("LAN", True, "aa:bb:cc:00:10:00", 1500),
        "vtnet2": ("opt1", False, "aa:bb:cc:00:10:02", 1500),
        "vtnet3": ("NEW", False, None, None),
    }
    assert rows["vtnet0"].ipv4_subnet == "24"  # the configuration's, not the mask
    assert (rows["vtnet0"].stats["rx_bytes"], rows["vtnet0"].stats["tx_bytes"]) == (1001, 2001)

    # An interface pfSense gives no state for is not down.
    user = SimpleNamespace(id=uuid4(), organization_id=gw.org_id, is_site_limited=False)
    listed = await dashboard_api.list_imported_interfaces(user, db_session, limit=50, offset=0)
    assert {row.external_id: row.status for row in listed.items} == {
        "vtnet0": "up",
        "vtnet1": "up",
        "vtnet2": "down",
        "vtnet3": "unknown",
    }


async def test_the_live_table_has_state_mac_and_counters() -> None:
    svc = _service("pfsense", _pfsense(get_interfaces=AdapterResult.ok(ANSWER)))
    body = await svc.get_live_interfaces(uuid4(), uuid4())
    live = {row["id"]: row for row in body["interfaces"]}
    assert {key: (row["name"], row["status"]) for key, row in live.items()} == {
        "wan": ("WAN", "up"),
        "lan": ("LAN", "up"),
        "opt1": ("opt1", "no carrier"),
        "opt2": ("NEW", "unknown"),
    }
    wan = live["wan"]
    assert (wan["mac_address"], wan["rx_bytes"], wan["tx_bytes"]) == (
        "aa:bb:cc:00:10:01",
        1001,
        2001,
    )
    assert "rx_bytes" not in live["opt2"]  # not counted, which is not zero
    assert body["statistics"] == ANSWER["statistics"]


@pytest.mark.parametrize(
    ("vendor", "row", "status"),
    [
        ("opnsense", {"identifier": "lan", "description": "LAN", "status": "down"}, "down"),
        ("mikrotik", {".id": "*1", "name": "ether1", "running": "false"}, "down"),
        ("mikrotik", {".id": "*1", "name": "ether1", "running": "true"}, "up"),
        ("openwrt", {"name": "lan", "status": "up"}, "up"),
    ],
)
async def test_the_other_vendors_rows_stay_as_they_are(
    db_session, monkeypatch, vendor: str, row: dict[str, Any], status: str
) -> None:
    gw = await _gateway(db_session, vendor)
    answer = {"interfaces": [row]}
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: _Adapter(interfaces=answer))
    await SyncService(db_session).sync_gateway(gw.id)
    [stored] = await _rows(db_session, ImportedInterface, gw)
    assert (stored.raw_data, stored.status) == (row, status)
