# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Editing a rule from the gateway API keeps what the edit does not name.

MikroTik: an edit without a chain went to ``forward``, so a router ``input``
rule stopped protecting the router. OPNsense and pfSense: an edit without an
interface went to LAN. OPNsense: its filter API reads ``enabled``, and a rule
sent with ``disabled`` (which it ignores) went live however it was asked for.
"""

from __future__ import annotations

from typing import Any, get_type_hints

import pytest
from pydantic import ValidationError

from app.modules.firewall import gateway_api
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import GatewayRulePushRequest, GatewayRuleUpdateRequest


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


# --- An edit names only what it changes; the action included (2026-12-06) ---
#
# The edit route took the push body, whose ``action`` is required, so the edit
# dialog had to restate the action to change a description or a port.


def _update(**fields: Any) -> dict[str, Any]:
    """What the edit route passes on, from the edit body."""
    return GatewayRuleUpdateRequest(**fields).model_dump(exclude_unset=True)


def test_the_edit_route_takes_the_edit_body() -> None:
    hints = get_type_hints(gateway_api.update_firewall_rule)
    assert hints["body"] is GatewayRuleUpdateRequest
    assert _update(description="web") == {"description": "web"}


@pytest.mark.parametrize(
    ("vendor", "expected"),
    [
        ("opnsense", {"description": "web"}),
        ("pfsense", {"descr": "web"}),
        ("mikrotik", {"comment": "web"}),
    ],
)
def test_an_edit_without_an_action_keeps_the_rules_action(
    vendor: str, expected: dict[str, Any]
) -> None:
    # Before, the body carried a default action (pass): a block rule renamed
    # from the dialog would have become a pass rule had the route allowed it.
    assert _vendor(vendor, _update(description="web"), update=True) == expected


def test_an_edit_that_names_an_action_sends_it() -> None:
    assert _vendor("opnsense", _update(action="deny"), update=True) == {"action": "block"}
    assert _vendor("pfsense", _update(action="reject"), update=True) == {"type": "reject"}
    assert _vendor("mikrotik", _update(action="deny"), update=True) == {"action": "drop"}


def test_a_null_action_or_flag_changes_nothing() -> None:
    body = _vendor(
        "opnsense",
        _update(action=None, enabled=None, log=None, protocol=None, description="x"),
        update=True,
    )
    assert body == {"description": "x"}


def test_a_null_port_still_clears_it() -> None:
    assert _vendor("opnsense", _update(dest_port=None), update=True) == {"destination_port": ""}


def test_an_edit_that_names_nothing_is_refused() -> None:
    with pytest.raises(ValidationError):
        GatewayRuleUpdateRequest()


@pytest.mark.parametrize("bad", [{"action": "accept-all"}, {"source": "10.0.0.1"}])
def test_an_unknown_action_or_field_is_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        GatewayRuleUpdateRequest(**bad)


@pytest.mark.parametrize("vendor", ["opnsense", "pfsense"])
@pytest.mark.parametrize(
    ("source", "destination", "family"),
    [
        (None, None, "inet"),
        ("192.0.2.0/24", "198.51.100.7", "inet"),
        ("2001:db8::/32", None, "inet6"),
        (None, "2001:db8::7", "inet6"),
        ("2001:db8::7", "2001:db8:1::/48", "inet6"),
        ("WEB_SERVERS", "any", "inet"),
    ],
)
def test_a_new_rule_for_an_ipv6_address_is_an_ipv6_rule(
    vendor: str, source: str | None, destination: str | None, family: str
) -> None:
    """Every new rule was an IPv4 one. OPNsense refuses an IPv6 address there, pfSense
    takes it and then loads no change (E1993, E2000)."""
    body = _vendor(vendor, _rule(source_address=source, dest_address=destination))

    assert body["ipprotocol"] == family


@pytest.mark.parametrize(
    ("source", "version"),
    [
        ("198.51.100.7", {}),
        ("2001:db8::7", {"ipprotocol": "inet6"}),
        ("2001:db8::/48", {"ipprotocol": "inet6"}),
        ("BAD_HOSTS", {}),
    ],
)
def test_an_ipv6_address_can_be_blocked(source: str, version: dict[str, str]) -> None:
    """``firewall.block_ip``, the answer of a rule to an attack."""
    from app.modules.firewall.module import _block_ip_payload

    assert _block_ip_payload({"source_net": source}) == {
        "action": "block",
        "source_net": source,
        "interface": "wan",
        **version,
    }
