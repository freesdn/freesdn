# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OpenWrt port forward's outside port can be changed on its own (E1487).

The edit dialog sends its whole form and only what changed is passed on. Without the
inside port the adapter took the edit for a script of before 26.12, whose port names meant
others, and refused it: the outside port changed only together with the inside one.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.modules.firewall.gateway_bodies import port_forward_edit
from tests.adapters.test_openwrt_alias_vlan_writes import _adapter, _Uci, _writable  # noqa: F401

FORWARD = {
    ".type": "redirect",
    "target": "DNAT",
    "name": "web",
    "src": "wan",
    "dest": "lan",
    "proto": "tcp",
    "src_dport": "8443",
    "dest_ip": "192.0.2.10",
    "dest_port": "443",
}


async def _edited(changes: dict[str, Any], **was: str) -> tuple[Any, dict[str, Any]]:
    """The dialog's edit of the router's one forward; its section after it."""
    before = {key: value for key, value in {**FORWARD, **was}.items() if value}
    box = _Uci(firewall={"web": before})
    adapter = _adapter(box)
    (row,) = (await adapter.get_port_forwards()).data["port_forwards"]
    shown = ("source_net", "source_port", "destination_port", "target_ip", "target_port")
    form = {key: row[key] for key in ("interface", "protocol", "description", *shown)}
    body = port_forward_edit("openwrt", {**form, "enabled": True, **changes}, row)
    return await adapter.update_port_forward(row["id"], body), box.config["firewall"]["web"]


@pytest.mark.parametrize(
    ("changes", "written"),
    [
        ({"destination_port": "9443"}, {"src_dport": "9443"}),
        ({"source_port": "1024-65535"}, {"src_port": "1024-65535"}),
        (
            {"destination_port": "9443", "description": "web 2"},
            {"src_dport": "9443", "name": "web 2"},
        ),
        (
            {"destination_port": "9443", "target_port": "8080"},
            {"src_dport": "9443", "dest_port": "8080"},
        ),
        ({"target_port": "8080"}, {"dest_port": "8080"}),
        ({}, {}),
    ],
)
async def test_only_the_changed_port_is_written(
    changes: dict[str, str], written: dict[str, str]
) -> None:
    result, section = await _edited(changes)

    assert result.success, result.error
    assert section == {**FORWARD, "enabled": "1", **written}


async def test_a_forward_to_the_same_port_keeps_having_none() -> None:
    """Without ``dest_port`` fw4 forwards to the outside port."""
    result, section = await _edited({"destination_port": "9443"}, dest_port="")

    assert result.success, result.error
    assert section["src_dport"] == "9443" and "dest_port" not in section


async def test_a_script_of_before_26_12_is_still_refused() -> None:
    box = _Uci(firewall={"web": dict(FORWARD)})
    adapter = _adapter(box)
    (row,) = (await adapter.get_port_forwards()).data["port_forwards"]

    body = port_forward_edit("openwrt", {"destination_port": "8080"}, None)
    result = await adapter.update_port_forward(row["id"], body)

    assert not result.success and "without target_port" in result.error
    assert box.writes() == []
