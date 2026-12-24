# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""UniFi v2 updates send the whole object (lab Network 11.1.61, 2026-12-15).

A one-field PUT was refused: static DNS and firewall policies 400, zones 500. The
change is applied to the object as stored, read from the client (the adapter's reads
are redacted, and a masked value must never be written back); a zone takes only its
id, name and networks.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from app.adapters.exceptions import AdapterError
from app.adapters.unifi.adapter import UniFiAdapter

_GATE = "app.adapters.unifi.adapter._is_adapter_read_only"
_ID = "c065204b-3d7d-43a2-b9d1-0adc7c336a48"
_OTHER = "2e06561a-f9d2-4746-8d37-97a0fe13d489"


def _adapter(read: str, rows: list[dict[str, Any]], put: str) -> tuple[UniFiAdapter, AsyncMock]:
    adapter = UniFiAdapter(host="192.0.2.1", username="admin", password="x", verify_ssl=False)
    adapter._verify_site_owned = AsyncMock()  # type: ignore[method-assign]
    setattr(adapter._api, read, AsyncMock(return_value=rows))
    sent = AsyncMock(return_value={"_id": _ID})
    setattr(adapter._api, put, sent)
    return adapter, sent


@pytest.fixture(autouse=True)
def _writes_allowed():
    with patch(_GATE, lambda: False):
        yield


async def test_a_static_dns_change_is_sent_as_the_whole_record() -> None:
    stored = {
        "_id": _ID,
        "key": "printer.lab.invalid",
        "record_type": "A",
        "value": "192.0.2.10",
        "enabled": True,
        "ttl": 0,
        "port": 0,
        "priority": 0,
        "weight": 0,
    }
    other = {**stored, "_id": _OTHER, "key": "nas.lab.invalid"}
    adapter, sent = _adapter("get_static_dns", [other, stored], "update_static_dns")
    await adapter.update_static_dns("default", _ID, {"value": "192.0.2.11"}, force=True)
    sent.assert_awaited_once_with(_ID, {**stored, "value": "192.0.2.11"})


async def test_a_policy_change_is_sent_as_the_whole_policy() -> None:
    stored = {
        "_id": _ID,
        "name": "block-iot",
        "action": "BLOCK",
        "ip_version": "BOTH",
        "source": {"zone_id": "z1", "matching_target": "ANY"},
        "destination": {"zone_id": "z2", "matching_target": "ANY"},
        "schedule": {"mode": "ALWAYS"},
        "predefined": False,
    }
    adapter, sent = _adapter("get_firewall_policies", [stored], "update_firewall_policy")
    await adapter.update_firewall_policy("default", _ID, {"enabled": True}, force=True)
    sent.assert_awaited_once_with(_ID, {**stored, "enabled": True})


async def test_a_nat_change_is_sent_as_the_whole_rule() -> None:
    # A one-field NAT PUT is a 500 on Network 11.1.61; the whole stored rule is a 200.
    stored = {
        "_id": _ID,
        "description": "web",
        "type": "DNAT",
        "ip_version": "IPV4",
        "protocol": "tcp_udp",
        "ip_address": "192.0.2.50",
        "port": "8080",
        "source_filter": {"filter_type": "NONE"},
        "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "port": "8080"},
        "is_predefined": False,
    }
    adapter, sent = _adapter("get_nat_rules", [stored], "update_nat_rule")
    await adapter.update_nat_rule("default", _ID, {"port": "8081"}, force=True)
    sent.assert_awaited_once_with(_ID, {**stored, "port": "8081"})


async def test_a_zone_change_sends_only_what_a_zone_update_takes() -> None:
    stored = {
        "_id": _ID,
        "name": "iot",
        "network_ids": ["n1"],
        "zone_key": None,
        "attr_no_edit": False,
        "cloud_template": None,
        "default_zone": False,
        "external_id": "e1",
    }
    adapter, sent = _adapter("get_firewall_zones", [stored], "update_firewall_zone")
    await adapter.update_firewall_zone("default", _ID, {"name": "iot-2"}, force=True)
    sent.assert_awaited_once_with(_ID, {"_id": _ID, "name": "iot-2", "network_ids": ["n1"]})


async def test_the_stored_object_goes_back_unmasked() -> None:
    # A secret-named field the adapter's reads would mask is sent back as stored.
    stored = {"_id": _ID, "key": "h.lab.invalid", "value": "192.0.2.10", "x_secret": "kept"}
    adapter, sent = _adapter("get_static_dns", [stored], "update_static_dns")
    await adapter.update_static_dns("default", _ID, {"enabled": False}, force=True)
    assert sent.await_args.args[1]["x_secret"] == "kept"


async def test_an_object_not_on_the_controller_sends_nothing() -> None:
    adapter, sent = _adapter("get_static_dns", [{"_id": _OTHER}], "update_static_dns")
    with pytest.raises(AdapterError, match="not on the controller; nothing was sent"):
        await adapter.update_static_dns("default", _ID, {"value": "192.0.2.11"}, force=True)
    sent.assert_not_awaited()


async def test_the_change_cannot_move_the_object_to_another_id() -> None:
    stored = {"_id": _ID, "key": "h.lab.invalid", "value": "192.0.2.10"}
    adapter, sent = _adapter("get_static_dns", [stored], "update_static_dns")
    await adapter.update_static_dns("default", _ID, {"_id": _OTHER, "value": "x"}, force=True)
    assert sent.await_args.args == (_ID, {"_id": _ID, "key": "h.lab.invalid", "value": "x"})


@pytest.mark.parametrize("kind", ["qos_rule", "traffic_rule", "traffic_route"])
async def test_a_rule_change_is_sent_as_the_whole_rule(kind: str) -> None:
    """E1069: turning a rule off sent ``enabled`` alone, which Network 11 refuses for the
    other v2 objects, and which would leave a rule without its targets."""
    stored = {
        "_id": _ID,
        "description": "video",
        "enabled": True,
        "matching_target": "DOMAIN",
        "domains": [{"domain": "video.lab.invalid"}],
        "target_devices": [{"type": "ALL_CLIENTS"}],
    }
    adapter, sent = _adapter(f"get_{kind}s", [{**stored, "_id": _OTHER}, stored], f"update_{kind}")

    await getattr(adapter, f"update_{kind}")("default", _ID, {"enabled": False}, force=True)

    sent.assert_awaited_once_with(_ID, {**stored, "enabled": False})
