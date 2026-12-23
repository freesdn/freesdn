# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense DHCP suppression deletes only the KEA scope FreeSDN made for that VLAN.

``delete_dhcp_scope`` (a limb's DHCP suppression in a VLAN distribution) took
the first KEA subnet whose description contained the interface name, so
suppressing ``vlan10`` deleted the scope ``[FreeSdn:managed] vlan100``. It now
takes only the exact description FreeSDN writes, and refuses when two match.
"""

from __future__ import annotations

from typing import Any

from app.adapters.opnsense.adapter import OPNsenseAdapter

U10 = "11111111-1111-4111-8111-111111111110"
U100 = "11111111-1111-4111-8111-111111111100"


class _Api:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.deleted: list[str] = []
        self.isc: list[str] = []

    async def dhcp_servers_26(self) -> dict[str, bool]:
        # Kea's own switch is on (its API answering is not enough any more).
        return {"kea_on": True, "dnsmasq_on": False}

    async def get_interfaces(self) -> list[dict[str, Any]]:
        return []  # the VLANs are bare: nobody else's scope can serve them

    async def get_interface_statistics(self) -> dict[str, Any]:
        return {}

    async def post(self, path: str, body: Any = None, **_: Any) -> Any:
        assert path == "/api/interfaces/vlan_settings/searchItem", path
        return {"rows": []}

    async def get_kea_dhcpv4_subnets(self) -> dict[str, Any]:
        return {"rows": self.rows}

    async def del_kea_dhcpv4_subnet(self, uuid: str, *, force: bool = False) -> dict:
        self.deleted.append(uuid)
        return {"result": "deleted"}

    async def apply_kea_changes(self, *, force: bool = False) -> dict:
        return {"status": "ok"}

    async def set_dhcpv4_interface(self, interface: str, body: dict, *, force: bool = False):
        self.isc.append(interface)
        return {"result": "saved"}

    async def apply_dhcp_changes(self, *, force: bool = False) -> dict:
        return {"status": "ok"}


def _adapter(rows: list[dict[str, Any]]) -> tuple[OPNsenseAdapter, _Api]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    api = _Api(rows)
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_suppressing_vlan10_leaves_vlan100s_scope() -> None:
    adapter, api = _adapter(
        [
            {"uuid": U100, "description": "[FreeSdn:managed] vlan100"},
            {"uuid": U10, "description": "[FreeSdn:managed] vlan10"},
        ]
    )
    result = await adapter.suppress_dhcp(10)
    assert result.success, result.error
    assert api.deleted == [U10]


async def test_no_exact_scope_deletes_no_kea_scope() -> None:
    adapter, api = _adapter([{"uuid": U100, "description": "[FreeSdn:managed] vlan100"}])
    await adapter.suppress_dhcp(10)
    assert api.deleted == []


async def test_two_scopes_with_the_same_description_delete_nothing() -> None:
    same = "[FreeSdn:managed] vlan10"
    adapter, api = _adapter(
        [{"uuid": U10, "description": same}, {"uuid": U100, "description": same}]
    )
    result = await adapter.suppress_dhcp(10)
    assert not result.success and "nothing was deleted" in (result.error or "")
    assert api.deleted == [] and api.isc == []
