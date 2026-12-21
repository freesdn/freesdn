# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Rule ids per vendor, rule updates that keep the interface, the IDS toggle.

* ``_extract_vendor_rule_id`` used to parse as ``(... or str(result)) if result
  else None``, so a reply without a "result" key (MikroTik, OpenWrt) gave no
  id, and an OPNsense reply could store the status word "saved" as the id.
* A rule update that names no interface used to send "lan", moving a WAN rule
  to LAN on the device.
* The IDS toggle route passed no target state, so the adapter call raised a
  TypeError and every toggle from the UI failed; OPNsense also reports the
  state as "1"/"0" strings, so the UI could not compute the target itself.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.base import AdapterResult
from app.adapters.opnsense.client import OPNsenseClient
from app.modules.firewall.gateway_service import GatewayService


class TestVendorRuleId:
    @pytest.mark.parametrize(
        ("vendor", "data", "expected"),
        [
            ("opnsense", {"result": "saved", "uuid": "0f4c-uuid"}, "0f4c-uuid"),
            ("mikrotik", {".id": "*1A", "chain": "forward"}, "*1A"),
            ("openwrt", {"section": "cfg0a92bd"}, "cfg0a92bd"),
            ("unifi", {"id": " 64fe01 "}, "64fe01"),
            ("unifi", {"rule_id": 7}, "7"),
            ("unifi", {"id": 0}, "0"),
        ],
    )
    def test_each_vendor_reply_gives_its_id(self, vendor, data, expected):
        result = AdapterResult.ok(data=data)
        assert GatewayService._extract_vendor_rule_id(vendor, result) == expected

    @pytest.mark.parametrize(
        "data",
        [
            {"result": "saved"},
            {"result": "failed"},
            {"uuid": True},
            {"id": "   "},
            {"id": None},
            {"id": ["a"]},
        ],
    )
    def test_a_status_word_or_odd_value_is_never_an_id(self, data):
        result = AdapterResult.ok(data=data)
        assert GatewayService._extract_vendor_rule_id("opnsense", result) is None

    def test_uuid_wins_over_other_keys(self):
        result = AdapterResult.ok(data={"id": "pos-3", "uuid": "real"})
        assert GatewayService._extract_vendor_rule_id("opnsense", result) == "real"


class TestRuleUpdateKeepsInterface:
    @pytest.mark.parametrize("vendor", ["opnsense", "pfsense"])
    def test_update_without_interface_leaves_it_out(self, vendor):
        out = GatewayService._translate_rule_to_vendor(vendor, {"action": "pass"}, update=True)
        assert "interface" not in out

    def test_update_with_interface_sends_it(self):
        out = GatewayService._translate_rule_to_vendor(
            "opnsense", {"action": "pass", "interface": "wan"}, update=True
        )
        assert out["interface"] == "wan"
        out = GatewayService._translate_rule_to_vendor(
            "pfsense", {"action": "pass", "interface": "wan"}, update=True
        )
        assert out["interface"] == ["wan"]

    def test_a_new_rule_still_defaults_to_lan(self):
        assert GatewayService._translate_rule_to_vendor("opnsense", {})["interface"] == "lan"
        assert GatewayService._translate_rule_to_vendor("pfsense", {})["interface"] == ["lan"]


class TestOpnsenseIdsToggle:
    @pytest.mark.parametrize(
        ("enabled", "path"),
        [
            (True, "/api/ids/settings/toggleRule/2010935/1"),
            (False, "/api/ids/settings/toggleRule/2010935/0"),
            (None, "/api/ids/settings/toggleRule/2010935"),
        ],
    )
    async def test_the_path_carries_the_target_state(self, enabled, path):
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        sent: list[tuple[str, bool]] = []

        async def _post(p: str, *_a: Any, force: bool = False, **_kw: Any) -> dict[str, Any]:
            sent.append((p, force))
            return {"status": "ok"}

        client.post = _post  # type: ignore[method-assign]
        await client.toggle_ids_rule("2010935", enabled, force=True)
        assert sent == [(path, True)]


async def test_the_adapter_reloads_the_rules_after_a_toggle():
    """toggleRule alone leaves Suricata on the old rule set."""
    from unittest.mock import AsyncMock, MagicMock

    from app.adapters.opnsense.adapter import OPNsenseAdapter

    a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    order: list[str] = []
    a._api = MagicMock()
    a._api.toggle_ids_rule = AsyncMock(
        side_effect=lambda *_a, **_k: order.append("toggle") or {"result": "ok"}
    )
    a._api.reload_ids_rules = AsyncMock(
        side_effect=lambda **_k: order.append("reload") or {"status": "ok"}
    )

    result = await a.toggle_ids_rule("2010935", False)

    assert result.success is True
    assert order == ["toggle", "reload"]
    a._api.toggle_ids_rule.assert_awaited_once_with("2010935", False, force=False)
