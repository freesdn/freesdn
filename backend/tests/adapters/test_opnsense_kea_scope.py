# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OPNsense DHCP scope on Kea is a subnet on the interface's network.

Lab, OPNsense 26.7 with Kea switched on (2026-12-06): every Kea scope FreeSDN made
failed. The client sent the subnet as ``subnet`` (26.x answers ``result: failed``
with no validations: the item is ``subnet4``), the DNS servers as
``domain-name-servers`` (silently dropped: the field is ``domain_name_servers``), a
scope without a subnet as ``<range_start>/24`` (host bits set), and a delete with
nothing to delete fell through to the ISC API, which 26.x does not have (404).
"""

from __future__ import annotations

from typing import Any

from app.adapters.opnsense.client import OPNsenseClient
from tests.adapters.test_opnsense_routed_vlan import LAN, OPT1, UNASSIGNED, _adapter, _Api

SUBNET_UUID = "33333333-3333-4333-8333-333333333333"
OTHER_UUID = "44444444-4444-4444-8444-444444444444"
MARKER = "[FreeSdn:managed] opt1"


class _KeaApi(_Api):
    def __init__(
        self,
        *,
        subnets: list[dict[str, Any]] | None = None,
        kea_listening: list[str] | None = None,
        export: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(export=export or [LAN, OPT1], servers={"kea_on": True, "dnsmasq_on": True})
        self.subnets = list(subnets or [])
        self.kea_listening = list(kea_listening if kea_listening is not None else ["lan"])

    async def get_kea_dhcpv4_subnets(self) -> dict[str, Any]:
        return {"rows": self.subnets}

    async def add_kea_dhcpv4_subnet(self, body: dict[str, Any], *, force: bool = False) -> dict:
        self.writes.append(("add_subnet", body))
        return {"result": "saved", "uuid": SUBNET_UUID}

    async def del_kea_dhcpv4_subnet(self, uuid: str, *, force: bool = False) -> dict:
        self.writes.append(("del_subnet", uuid))
        return {"result": "deleted"}

    async def get_kea_listen_interfaces(self) -> list[str]:
        return self.kea_listening

    async def set_kea_listen_interfaces(self, names: list[str], *, force: bool = False):
        self.writes.append(("kea_listen", names))
        return {"result": "saved"}

    async def apply_kea_changes(self, *, force: bool = False) -> dict:
        self.writes.append(("kea_reconfigure", None))
        return {"status": "ok"}

    async def set_dhcpv4_interface(self, interface: str, body: dict, *, force: bool = False):
        self.writes.append(("isc", interface))
        return {"result": "saved"}


async def _create(api: _KeaApi, start: str = "198.18.98.100", end: str = "198.18.98.200"):
    return await _adapter(api).create_dhcp_scope(
        "opt1",
        start,
        end,
        gateway="198.18.98.1",
        subnet="198.18.98.7/24",  # the engine's context: never sent as it is
        dns_servers=["198.18.98.1", "192.0.2.53"],
        lease_time=7200,
    )


async def test_a_kea_scope_is_a_subnet_on_the_interfaces_network() -> None:
    api = _KeaApi()
    result = await _create(api)
    assert result.success, result.error
    assert result.data["backend"] == "kea" and result.data["listen_added"] is True
    assert api.writes == [
        (
            "add_subnet",
            {
                "subnet": "198.18.98.0/24",
                "description": MARKER,
                "option_data_autocollect": "0",
                "pools": "198.18.98.100-198.18.98.200",
                "option_data": {
                    "routers": "198.18.98.1",
                    "domain_name_servers": "198.18.98.1,192.0.2.53",
                },
                "valid_lifetime": "7200",
            },
        ),
        ("kea_listen", ["lan", "opt1"]),
        ("kea_reconfigure", None),
    ]


async def test_kea_already_listening_there_is_left_as_it_is() -> None:
    api = _KeaApi(kea_listening=["lan", "opt1"])
    result = await _create(api)
    assert result.success and result.data["listen_added"] is False
    assert [w[0] for w in api.writes] == ["add_subnet", "kea_reconfigure"]


async def test_no_kea_scope_on_a_vlan_that_is_not_an_interface() -> None:
    api = _KeaApi(export=[LAN, UNASSIGNED])
    result = await _create(api)
    assert not result.success and result.error_code == "NOT_SUPPORTED", result
    assert "Kea" in (result.error or "") and api.writes == []


async def test_no_kea_scope_outside_the_interfaces_network() -> None:
    api = _KeaApi()
    result = await _create(api, "192.0.2.100", "192.0.2.200")
    assert not result.success and result.error_code == "INVALID_CONFIG", result
    assert api.writes == []


async def test_freesdns_kea_subnet_already_there_is_not_added_twice() -> None:
    api = _KeaApi(
        subnets=[{"uuid": SUBNET_UUID, "description": MARKER, "subnet": "198.18.98.0/24"}]
    )
    result = await _create(api)
    assert result.success and result.data["already_existed"] is True
    assert result.data["uuid"] == SUBNET_UUID and api.writes == []


async def test_deleting_a_kea_scope_deletes_only_freesdns_subnet() -> None:
    api = _KeaApi(
        subnets=[
            {"uuid": OTHER_UUID, "description": "operator's"},
            {"uuid": SUBNET_UUID, "description": MARKER},
        ]
    )
    result = await _adapter(api).delete_dhcp_scope("opt1")
    assert result.success and result.data["uuid"] == SUBNET_UUID
    assert api.writes == [("del_subnet", SUBNET_UUID), ("kea_reconfigure", None)]


async def test_deleting_a_kea_scope_freesdn_never_made_says_so_and_skips_isc() -> None:
    api = _KeaApi(subnets=[{"uuid": OTHER_UUID, "description": "operator's"}])
    result = await _adapter(api).delete_dhcp_scope("opt1")
    assert result.success and result.data["already_absent"] is True, result
    assert api.writes == []


class _Posts(OPNsenseClient):
    def __init__(self) -> None:
        self.sent: list[tuple[str, Any]] = []

    async def post(self, path: str, data: Any = None, **_: Any) -> Any:  # type: ignore[override]
        self.sent.append((path, data))
        return {"result": "saved"}

    async def get(self, path: str, **_: Any) -> Any:  # type: ignore[override]
        if path == f"/api/kea/dhcpv4/getSubnet/{SUBNET_UUID}":
            # The subnet a set* changes is read first (setBase creates an unknown id).
            return {"subnet4": {"subnet": "198.18.98.0/24"}}
        assert path == "/api/kea/dhcpv4/get"
        return {
            "dhcpv4": {
                "general": {
                    "interfaces": {
                        "lan": {"value": "LAN", "selected": 1},
                        "opt1": {"value": "guests", "selected": 0},
                    }
                }
            }
        }


async def test_the_client_names_the_kea_item_subnet4() -> None:
    client = _Posts()
    await client.add_kea_dhcpv4_subnet({"subnet": "198.18.98.0/24"})
    await client.set_kea_dhcpv4_subnet(SUBNET_UUID, {"pools": "198.18.98.110-198.18.98.190"})
    assert client.sent == [
        ("/api/kea/dhcpv4/addSubnet", {"subnet4": {"subnet": "198.18.98.0/24"}}),
        (
            f"/api/kea/dhcpv4/setSubnet/{SUBNET_UUID}",
            {"subnet4": {"pools": "198.18.98.110-198.18.98.190"}},
        ),
    ]


async def test_the_client_reads_and_sets_keas_interfaces() -> None:
    client = _Posts()
    assert await client.get_kea_listen_interfaces() == ["lan"]
    await client.set_kea_listen_interfaces(["lan", "opt1"])
    assert client.sent == [
        ("/api/kea/dhcpv4/set", {"dhcpv4": {"general": {"interfaces": "lan,opt1"}}})
    ]
