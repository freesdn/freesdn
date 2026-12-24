# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device whose detail read failed is named in the topology answer (E894).

Its row of the device list has no uplink, so the answer looked as if its links were gone.
"""

from __future__ import annotations

from typing import Any

from app.adapters.omada.adapter import OmadaAdapter

SWITCH, AP = "AA-BB-CC-00-00-01", "AA-BB-CC-00-00-02"


async def test_a_failed_detail_read_is_named(monkeypatch: Any) -> None:
    adapter = OmadaAdapter("192.0.2.50", "reader", "x")
    devices = [{"mac": SWITCH, "type": "switch"}, {"mac": AP, "type": "ap"}]
    fails = {AP}

    async def request(_method: str, path: str, **_kw: Any) -> Any:
        mac = path.rsplit("/", 1)[-1]
        if mac in fails:
            raise TimeoutError("no answer")
        uplink = {"uplink": {"mac": SWITCH, "port": 3}} if mac == AP else {}
        return {"mac": mac, "type": "ap" if mac == AP else "switch", **uplink}

    async def listed(_site: str, *_a: Any) -> list[dict[str, Any]]:
        return devices

    async def site() -> str:
        return "s1"

    async def no_clients(*_a: Any, **_kw: Any) -> list[Any]:
        return []

    client = adapter._client
    monkeypatch.setattr(client, "_request", request)
    monkeypatch.setattr(client, "get_devices", listed)
    monkeypatch.setattr(client, "get_clients", no_clients)
    monkeypatch.setattr(adapter, "_ensure_site_id", site)

    answer = await adapter.get_topology_data()
    assert (len(answer["devices"]), answer["links"]) == (2, [])
    assert answer["not_read"] == ["AA:BB:CC:00:00:02"]

    fails.clear()
    answer = await adapter.get_topology_data()
    assert (len(answer["links"]), answer["not_read"]) == (1, [])
