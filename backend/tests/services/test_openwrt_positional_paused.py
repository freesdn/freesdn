# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt tab edits and deletes of an anonymous UCI section are paused.

libuci names an anonymous section ``cfg`` + its ordinal + a hash of its type
only (lab OpenWrt 25.12: every firewall rule is ``cfgNN92bd``), so after an
earlier section is removed the next one takes the name. A staged edit or delete
aimed at that name could change another rule. 26.12.0 refuses it with nothing
written; named sections and creates still work.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.adapters.openwrt.adapter import is_positional_uci_name
from app.services import adapter_openwrt_dhcp, adapter_openwrt_firewall


@pytest.mark.parametrize(
    ("name", "positional"),
    [
        ("cfg0592bd", True),
        ("cfg1a2b3c4d", True),
        ("wan_ssh", False),
        ("cfg", False),
        ("cfg05_92bd", False),
        (None, False),
    ],
)
def test_positional_names(name: Any, positional: bool) -> None:
    assert is_positional_uci_name(name) is positional


def _client(method: str, key: str, items: list[dict[str, Any]]) -> Any:
    return SimpleNamespace(**{method: AsyncMock(return_value=AdapterResult.ok(data={key: items}))})


@pytest.mark.parametrize(
    ("module", "feature", "method", "key"),
    [
        (adapter_openwrt_firewall, "openwrt.firewall.rule", "get_firewall_rules", "rules"),
        (
            adapter_openwrt_firewall,
            "openwrt.firewall.port_forward",
            "get_port_forwards",
            "port_forwards",
        ),
        (
            adapter_openwrt_dhcp,
            "openwrt.dhcp.static_host",
            "get_dhcp_static_mappings",
            "static_mappings",
        ),
    ],
)
async def test_an_anonymous_section_is_not_a_target(
    module: Any, feature: str, method: str, key: str
) -> None:
    client = _client(method, key, [{"id": "u-1", "uci_name": "cfg0592bd"}])
    with pytest.raises(HTTPException) as refused:
        await module._verify_target_owned(client, feature, "u-1")
    assert refused.value.status_code == 400
    assert "Nothing was written" in refused.value.detail


@pytest.mark.parametrize(
    ("module", "feature", "method", "key"),
    [
        (adapter_openwrt_firewall, "openwrt.firewall.rule", "get_firewall_rules", "rules"),
        (
            adapter_openwrt_dhcp,
            "openwrt.dhcp.static_host",
            "get_dhcp_static_mappings",
            "static_mappings",
        ),
    ],
)
async def test_a_named_section_still_is(module: Any, feature: str, method: str, key: str) -> None:
    client = _client(method, key, [{"id": "u-1", "uci_name": "wan_ssh"}])
    assert await module._verify_target_owned(client, feature, "u-1") == "wan_ssh"
    assert await module._verify_target_owned(client, feature, "wan_ssh") == "wan_ssh"
