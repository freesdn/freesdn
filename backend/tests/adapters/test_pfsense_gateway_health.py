# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense gateway health and health check, from the rows a real pfSense CE 2.8.1
with pfREST 2.11.1 answered in the 27.01 lab (addresses are the lab's own).

Before: get_gateway_status handed pfREST's bare list on, so the gateway health
page answered 502 and the firewall poll never saw a pfSense gateway; the deep
health check had no pfSense (or MikroTik) method and answered 500.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.pfsense.gateway_health import gateway_health
from app.modules.firewall.gateway_service import GatewayAggregateReadError, GatewayService
from app.modules.firewall.gateway_system_reads import health_payload
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter

STATUS = [
    {
        "id": 0,
        "name": "WANGW",
        "srcip": "10.250.0.12",
        "monitorip": "10.250.0.1",
        "delay": 0.156,
        "stddev": 0.041,
        "loss": 0,
        "status": "online",
        "substatus": "none",
    }
]
ROUTING = [
    {
        "id": 0,
        "name": "WANGW",
        "interface": "wan",
        "gateway": "10.250.0.1",
        "ipprotocol": "inet",
        "disabled": False,
        "monitor": None,
    }
]
DEFAULT = {"defaultgw4": "WANGW", "defaultgw6": None}


def _box() -> FakePfSense:
    return FakePfSense(
        reads={
            "/status/gateways": copy.deepcopy(STATUS),
            "/routing/gateways": copy.deepcopy(ROUTING),
            "/routing/gateway/default": dict(DEFAULT),
            "/status/system": {"uptime": "00 Hour 06 Minutes 40 Seconds", "cpu_usage": 3},
            "/system/hostname": {"hostname": "lab-pfsense", "domain": "home.arpa"},
            "/system/version": {"version": "2.8.1-RELEASE", "base": "2.8.1", "patch": "0"},
        }
    )


def test_the_lab_rows_become_one_healthy_default_gateway() -> None:
    data = gateway_health(STATUS, ROUTING, DEFAULT)
    assert data == {
        "gateways": [
            {
                "name": "WANGW",
                "interface": "wan",
                "address": "10.250.0.1",
                "monitor_ip": "10.250.0.1",
                "status": "online",
                "status_text": "online",
                "default_gateway": True,
                "loss_pct": 0.0,
                "delay_ms": 0.156,
                "stddev_ms": 0.041,
            }
        ],
        "count": 1,
    }
    assert health_payload(data) == data


def test_a_gateway_pfsense_made_itself_keeps_what_the_monitor_says() -> None:
    dhcp = {**STATUS[0], "name": "WAN_DHCP", "monitorip": "none", "delay": None}
    data = gateway_health([*STATUS, dhcp], ROUTING, DEFAULT)
    row = data["gateways"][1]
    assert row == {
        "name": "WAN_DHCP",
        "status": "online",
        "status_text": "online",
        "default_gateway": False,
        "loss_pct": 0.0,
        "delay_ms": None,
        "stddev_ms": 0.041,
    }
    health_payload(data)


@pytest.mark.parametrize(
    ("status", "substatus", "measured", "expected"),
    [
        ("online", "none", True, "online"),
        ("online", "highloss", True, "loss"),
        ("online", "delay", True, "delay"),
        ("down", "highloss", True, "offline"),
        ("force_down", "none", False, "offline"),
        ("none", "none", False, "none"),
        ("none", "none", True, "online"),
        ("pending", "", False, "pending"),
        ("something-new", "", True, "unknown"),
    ],
)
def test_monitor_states(status: str, substatus: str, measured: bool, expected: str) -> None:
    row = {"name": "GW", "status": status, "substatus": substatus, "loss": None}
    row |= {"delay": "1.5ms", "stddev": "0.2ms"} if measured else {"delay": None, "stddev": ""}
    gw = gateway_health([row], [], DEFAULT)["gateways"][0]
    assert gw["status"] == expected
    assert gw["loss_pct"] is None
    if measured:
        assert (gw["delay_ms"], gw["stddev_ms"]) == (1.5, 0.2)
    assert gw["status_text"] == (status if substatus in ("", "none") else f"{status} ({substatus})")


@pytest.mark.parametrize("default", [{"defaultgw4": "", "defaultgw6": "-"}, {}])
def test_an_automatic_default_names_no_gateway(default: dict[str, Any]) -> None:
    gw = gateway_health(STATUS, ROUTING, default)["gateways"][0]
    assert "default_gateway" not in gw


@pytest.mark.parametrize(
    ("status", "routing", "default"),
    [
        ({"name": "WANGW"}, ROUTING, DEFAULT),  # not a list
        (STATUS, ROUTING, None),  # no default answer
        ([*STATUS, STATUS[0]], ROUTING, DEFAULT),  # the same gateway twice
        (STATUS, [*ROUTING, ROUTING[0]], DEFAULT),
        ([{**STATUS[0], "name": " WANGW"}], ROUTING, DEFAULT),
        ([{**STATUS[0], "status": ""}], ROUTING, DEFAULT),
        ([{**STATUS[0], "loss": 140}], ROUTING, DEFAULT),
        ([{**STATUS[0], "delay": -1}], ROUTING, DEFAULT),
        ([{**STATUS[0], "delay": "fast"}], ROUTING, DEFAULT),
        ([{**STATUS[0], "delay": True}], ROUTING, DEFAULT),
        ([{**STATUS[0], "loss": float("nan")}], ROUTING, DEFAULT),
        ([{**STATUS[0], "monitorip": ["10.250.0.1"]}], ROUTING, DEFAULT),
    ],
)
def test_an_answer_it_cannot_read_is_refused(status: Any, routing: Any, default: Any) -> None:
    with pytest.raises(ValueError):
        gateway_health(status, routing, default)


async def test_the_adapter_reads_the_three_answers() -> None:
    box = _box()
    adapter = make_adapter(box)
    result = await adapter.get_gateway_status()
    assert result.success
    assert result.data["count"] == 1 and result.data["gateways"][0]["default_gateway"] is True
    paths = [c.path for c in box.calls]
    assert paths == ["/status/gateways", "/routing/gateways", "/routing/gateway/default"]
    assert all(c.method == "GET" for c in box.calls)


async def test_an_unreadable_answer_is_a_plain_failure() -> None:
    box = _box()
    box.reads["/status/gateways"] = [{**STATUS[0], "loss": 140}]
    adapter = make_adapter(box)
    result = await adapter.get_gateway_status()
    assert not result.success
    assert result.error == "Gateway status is unavailable" and result.error_code is None


async def test_health_check_answers_like_the_opnsense_one() -> None:
    adapter = make_adapter(_box())
    result = await adapter.health_check()
    assert result.success
    assert result.data["reachable"] is True
    assert result.data["hostname"] == "lab-pfsense"
    assert result.data["uptime"] == "00 Hour 06 Minutes 40 Seconds"
    assert [g["name"] for g in result.data["gateways"]] == ["WANGW"]


async def test_health_check_fails_when_the_box_does() -> None:
    box = _box()
    box.errors[("GET", "/status/system")] = (500, "boom")
    adapter = make_adapter(box)
    result = await adapter.health_check()
    assert not result.success


async def test_the_connection_test_names_the_host() -> None:
    adapter = make_adapter(_box())
    result = await adapter.test_connection()
    assert result.success and result.data["hostname"] == "lab-pfsense"


async def test_the_connection_test_passes_without_the_name() -> None:
    box = _box()
    box.errors[("GET", "/system/hostname")] = (403, "forbidden")
    adapter = make_adapter(box)
    result = await adapter.test_connection()
    assert result.success and result.data["hostname"] is None
    assert result.data["version"] == "2.8.1-RELEASE"


class _Opened:
    def __init__(self, adapter: Any) -> None:
        self.pair = (SimpleNamespace(id=uuid4(), vendor="mikrotik"), adapter)

    async def __aenter__(self) -> Any:
        return self.pair

    async def __aexit__(self, *_exc: object) -> bool:
        return False


async def test_a_gateway_without_a_deep_check_answers_501() -> None:
    # MikroTik has no deep check, and BaseAdapter stubs get_* names only.
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    assert getattr(adapter, "health_check", None) is None
    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = AsyncMock(return_value=_Opened(adapter))  # type: ignore[method-assign]
    with pytest.raises(GatewayAggregateReadError) as caught:
        await svc.health_check_live(uuid4(), uuid4())
    assert caught.value.status_code == 501


async def test_a_gateway_with_a_deep_check_reports_it() -> None:
    adapter = SimpleNamespace(
        health_check=AsyncMock(return_value=SimpleNamespace(success=True, data={"reachable": True}))
    )
    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = AsyncMock(return_value=_Opened(adapter))  # type: ignore[method-assign]
    body = await svc.health_check_live(uuid4(), uuid4())
    assert body["healthy"] is True and body["health"] == {"reachable": True}
