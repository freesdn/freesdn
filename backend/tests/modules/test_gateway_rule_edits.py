# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Editing a rule from the gateway API keeps what the edit does not name.

MikroTik: an edit without a chain went to ``forward``, so a router ``input``
rule stopped protecting the router. OPNsense and pfSense: an edit without an
interface went to LAN. OPNsense: its filter API reads ``enabled``, and a rule
sent with ``disabled`` (which it ignores) went live however it was asked for.
"""

from __future__ import annotations

from typing import Any

from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import GatewayRulePushRequest


def _rule(**fields: Any) -> dict[str, Any]:
    return GatewayRulePushRequest(action="deny", **fields).model_dump()


def _vendor(vendor: str, rule: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return GatewayService._translate_rule_to_vendor(vendor, rule, **kw)


def test_a_mikrotik_edit_without_a_chain_keeps_the_rules_chain() -> None:
    body = _vendor("mikrotik", _rule(source_address="192.0.2.0/24"), update=True)
    assert "chain" not in body
    assert body["src-address"] == "192.0.2.0/24"


def test_a_mikrotik_edit_names_its_chain_when_asked() -> None:
    body = _vendor("mikrotik", _rule(chain="input", interface="ether1"), update=True)
    assert (body["chain"], body["in-interface"]) == ("input", "ether1")


def test_a_new_mikrotik_rule_still_defaults_to_forward() -> None:
    assert _vendor("mikrotik", _rule())["chain"] == "forward"


def test_opnsense_gets_enabled_not_disabled() -> None:
    off = _vendor("opnsense", _rule(enabled=False))
    on = _vendor("opnsense", _rule(enabled=True))
    assert (off["enabled"], on["enabled"]) == ("0", "1")
    assert "disabled" not in off


def test_an_edit_without_an_interface_keeps_the_rules_interface() -> None:
    for vendor in ("opnsense", "pfsense"):
        assert "interface" not in _vendor(vendor, _rule(), update=True)
        assert _vendor(vendor, _rule(interface="wan"), update=True)["interface"] in ("wan", ["wan"])
        assert _vendor(vendor, _rule())["interface"] in ("lan", ["lan"])


def _edit(**fields: Any) -> dict[str, Any]:
    """What the edit route passes on: only the fields the request names."""
    return GatewayRulePushRequest(action="deny", **fields).model_dump(exclude_unset=True)


def test_an_opnsense_edit_sends_only_what_it_names() -> None:
    body = _vendor("opnsense", _edit(description="web"), update=True)
    # A disabled rule stays disabled, its addresses, direction and family
    # stay: none of them is named.
    assert body == {"action": "block", "description": "web"}


def test_an_edit_that_names_enabled_sends_it() -> None:
    assert _vendor("opnsense", _edit(enabled=False), update=True)["enabled"] == "0"
    assert _vendor("mikrotik", _edit(enabled=False), update=True)["disabled"] == "true"
    assert _vendor("pfsense", _edit(enabled=False), update=True)["disabled"] is True


def test_a_mikrotik_edit_without_enabled_does_not_reenable() -> None:
    body = _vendor("mikrotik", _edit(dest_port="443"), update=True)
    assert body == {"action": "drop", "dst-port": "443"}


def test_a_pfsense_edit_keeps_its_family_and_addresses() -> None:
    body = _vendor("pfsense", _edit(source_address="192.0.2.0/24"), update=True)
    assert "ipprotocol" not in body and "dst" not in body and "destination" not in body
    assert body.get("src", body.get("source")) == "192.0.2.0/24"


def test_a_new_rule_still_gets_the_whole_body() -> None:
    body = _vendor("opnsense", _rule())
    assert {"direction", "ipprotocol", "source_net", "destination_net", "enabled"} <= set(body)
