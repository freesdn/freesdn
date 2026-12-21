# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt OpenVPN instances from the gateway page.

Found on the lab OpenWrt 25.12.6 with the approved openvpn-openssl (2026-12-09): the
page's create went to UCI as it was (``protocol``, ``dev_type``, ``description``,
JSON booleans and nulls) and rpcd refused it (INVALID_ARGUMENT), and an edit wrote
option names OpenWrt's OpenVPN never reads. A create is now refused with the reason
(an instance needs its certificate and key files on the router); an edit becomes
OpenVPN's own options for the instance it is (a server or a client).
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.openwrt.adapter import OpenWRTAdapter
from tests.adapters.test_openwrt_section_identity import FakeUci, _rows

SERVER = {
    ".type": "openvpn",
    ".name": "lab_server",
    "enabled": "0",
    "proto": "udp",
    "port": "1194",
    "dev": "tun",
    "server": "10.8.0.0 255.255.255.0",
    "ca": "/etc/openvpn/ca.crt",
}
CLIENT = {
    ".type": "openvpn",
    ".name": "lab_client",
    "enabled": "0",
    "client": "1",
    "proto": "udp",
    "dev": "tun",
    "remote": ["192.0.2.60 1194"],
}


def _adapter(*sections: dict[str, Any]) -> tuple[OpenWRTAdapter, FakeUci]:
    fake = FakeUci({"openvpn": [dict(s) for s in sections]})
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = fake  # type: ignore[assignment]
    adapter._capabilities["openvpn"] = True
    adapter._capabilities_checked = True
    return adapter, fake


async def _id(adapter: OpenWRTAdapter, name: str) -> str:
    rows = _rows(await adapter.get_openvpn_status())
    return next(r["id"] for r in rows if r["name"] == name)


async def test_a_create_is_refused_with_the_reason_and_writes_nothing() -> None:
    adapter, fake = _adapter()
    page = {
        "description": "fsdn",
        "role": "server",
        "protocol": "udp",
        "port": 11962,
        "dev_type": "tun",
        "enabled": True,
        "tunnel_network": "198.18.42.0/24",
        "certificate": None,
        "remote": None,
    }

    result = await adapter.create_openvpn_instance(page)

    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert (
        "certificates and keys as files" in result.error and "Nothing was changed" in result.error
    )
    assert fake.packages["openvpn"] == [] and fake.commits == []


async def test_a_server_edit_becomes_openvpns_own_options() -> None:
    adapter, fake = _adapter(SERVER)

    result = await adapter.update_openvpn_instance(
        await _id(adapter, "lab_server"),
        {"protocol": "tcp", "port": 11963, "enabled": True, "tunnel_network": "198.18.42.0/24"},
    )

    assert result.success, result.error
    assert fake.packages["openvpn"][0] == {
        **SERVER,
        "enabled": "1",
        "proto": "tcp-server",
        "port": "11963",
        "server": "198.18.42.0 255.255.255.0",
    }
    assert fake.commits == ["openvpn"]


async def test_a_client_edit_becomes_openvpns_own_options() -> None:
    adapter, fake = _adapter(CLIENT)

    result = await adapter.update_openvpn_instance(
        await _id(adapter, "lab_client"),
        {"protocol": "TCP4", "remote": "vpn.example.test 1195", "enabled": False},
    )

    assert result.success, result.error
    assert fake.packages["openvpn"][0] == {
        **CLIENT,
        "proto": "tcp4-client",
        "remote": ["vpn.example.test 1195"],
        "enabled": "0",
    }


@pytest.mark.parametrize(
    ("instance", "body", "reason"),
    [
        (SERVER, {"certificate": "5f0c1a2b"}, "names its certificate and key files"),
        (SERVER, {"remote": "192.0.2.61"}, "a server has no server address"),
        (CLIENT, {"tunnel_network": "198.18.42.0/24"}, "a client has no tunnel network"),
        (SERVER, {"role": "client"}, "its role is not changed"),
        (SERVER, {"description": "Lab server"}, "has no description"),
        (SERVER, {"protocol": "sctp"}, "unknown OpenVPN protocol"),
        (SERVER, {"protocol": "tcp-client"}, "unknown OpenVPN protocol"),
        (SERVER, {"tunnel_network": "fd00::/64"}, "an IPv4 network"),
        (CLIENT, {"remote": "192.0.2.61; up /bin/sh"}, "a host name or address"),
    ],
)
async def test_an_edit_that_cannot_be_made_changes_nothing(
    instance: dict[str, Any], body: dict[str, Any], reason: str
) -> None:
    adapter, fake = _adapter(instance)

    result = await adapter.update_openvpn_instance(await _id(adapter, instance[".name"]), body)

    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert reason in result.error and "Nothing was changed" in result.error
    assert fake.packages["openvpn"][0] == instance and fake.commits == []


async def test_the_form_s_unchanged_description_is_the_instance_name() -> None:
    """The page's form starts the description from the row's name (OpenWrt rows have no
    description), so sending it back unchanged is no change."""
    adapter, fake = _adapter(SERVER)

    result = await adapter.update_openvpn_instance(
        await _id(adapter, "lab_server"), {"description": "lab_server", "port": 1195}
    )

    assert result.success, result.error
    assert fake.packages["openvpn"][0]["port"] == "1195"
    assert "description" not in fake.packages["openvpn"][0]


async def test_an_unknown_instance_is_not_found() -> None:
    adapter, fake = _adapter(SERVER)

    result = await adapter.update_openvpn_instance("not-an-id", {"port": 1195})

    assert not result.success and result.error_code == "NOT_FOUND"
    assert fake.commits == []


async def test_rows_say_the_role_the_tunnel_and_the_server() -> None:
    """The page's form read role, tunnel_network and remote, which OpenWrt rows lacked:
    it showed every client as a server, with no tunnel."""
    adapter, _ = _adapter(SERVER, CLIENT)

    rows = {r["name"]: r for r in _rows(await adapter.get_openvpn_status())}

    fields = ("role", "tunnel_network", "remote")
    assert {k: rows["lab_server"][k] for k in fields} == {
        "role": "server",
        "tunnel_network": "10.8.0.0/24",
        "remote": None,
    }
    assert {k: rows["lab_client"][k] for k in fields} == {
        "role": "client",
        "tunnel_network": None,
        "remote": "192.0.2.60 1194",
    }


@pytest.mark.parametrize(
    ("instance", "field", "row_key"),
    [
        (SERVER, "tunnel_network", "tunnel_network"),
        (SERVER, "protocol", "proto"),
        (CLIENT, "remote", "remote"),
        (CLIENT, "protocol", "proto"),
        (
            {**CLIENT, "proto": "tcp6-client", "remote": ["vpn.example.test 1194 tcp6"]},
            "remote",
            "remote",
        ),
        ({**CLIENT, "proto": "tcp6-client"}, "protocol", "proto"),
    ],
)
async def test_what_a_row_says_the_edit_takes_back_unchanged(
    instance: dict[str, Any], field: str, row_key: str
) -> None:
    """The page sends a field it shows only when it changed, so each must read back in a
    form the edit accepts: a one-character change to it would fail otherwise."""
    adapter, fake = _adapter(instance)
    [row] = _rows(await adapter.get_openvpn_status())

    result = await adapter.update_openvpn_instance(row["id"], {field: row[row_key]})

    assert result.success, result.error
    assert fake.packages["openvpn"][0] == instance


async def test_a_client_s_other_servers_are_kept() -> None:
    adapter, fake = _adapter({**CLIENT, "remote": ["192.0.2.60 1194", "192.0.2.62 1194"]})

    result = await adapter.update_openvpn_instance(
        await _id(adapter, "lab_client"), {"remote": "192.0.2.61 1194"}
    )

    assert result.success, result.error
    assert fake.packages["openvpn"][0]["remote"] == ["192.0.2.61 1194", "192.0.2.62 1194"]
