# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Partial gateway edits and traffic shaper writes in each vendor's terms.

Source NAT, WireGuard, static route and shaper edits carry only the fields the
caller set. The translators filled every field anyway: an edit without
``enabled`` turned a disabled object back on, one without ``description``
blanked a route's description. They now send only what was sent (empty
clears it on an edit; a new object leaves it to the vendor's default).

Shaper writes passed the API body to OPNsense, whose TrafficShaper model calls
the unit ``bandwidthMetric``, the delay ``delay``, the rule's protocol
``proto`` and its pipe or queue ``target`` (model in OPNsense core); the
readers used ``bandwidth_Metric`` and ``protocol``. OpenWrt SQM took the
dialog's 100 Mbit as 100 kbit/s and had no way to get an interface.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import (
    ShaperPipeRequest,
    ShaperQueueRequest,
    ShaperRuleRequest,
)
from tests.adapters.test_openwrt_section_identity import FakeUci

PIPE = ShaperPipeRequest(
    bandwidth=100, bandwidth_metric="Mbit", description="wan down"
).model_dump()
QUEUE = ShaperQueueRequest(description="voip", pipe="p-1", weight=60).model_dump()
RULE = ShaperRuleRequest(
    description="voip out",
    interface="wan",
    protocol="udp",
    destination="198.51.100.0/24",
    target_queue="q-1",
    direction="upload",
).model_dump()


# ─── partial edits ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("kind", "edit", "sent"),
    [
        ("source_nat", {"description": "renamed"}, {"description": "renamed"}),
        ("wireguard_server", {"listen_port": 51999}, {"port": "51999"}),
        (
            "wireguard_peer",
            {"name": "laptop", "keepalive": 30},
            {"name": "laptop", "keepalive": "30"},
        ),
        ("shaper_pipe", {"bandwidth": 50}, {"bandwidth": "50"}),
        (
            "static_route",
            {"network": "198.51.100.0/24", "gateway": "LAN_GW"},
            {"network": "198.51.100.0/24", "gateway": "LAN_GW"},
        ),
    ],
)
def test_an_opnsense_edit_sends_only_what_was_sent(
    kind: str, edit: dict[str, Any], sent: dict[str, Any]
) -> None:
    body = vendor_body("opnsense", kind, edit, partial=True)
    assert body == sent  # no "enabled": "1", no blank description


def test_a_pfsense_route_edit_keeps_it_disabled_and_described() -> None:
    edit = {"network": "198.51.100.0/24", "gateway": "LAN_GW"}
    assert vendor_body("pfsense", "static_route", edit, partial=True) == edit


def test_an_edit_clears_what_it_sends_empty() -> None:
    assert vendor_body(
        "opnsense", "wireguard_peer", {"endpoint_address": None, "preshared_key": ""}, partial=True
    ) == {"serveraddress": "", "psk": ""}
    assert vendor_body("pfsense", "static_route", {"description": None}, partial=True) == {
        "descr": ""
    }


def test_an_edit_still_disables() -> None:
    assert vendor_body("opnsense", "source_nat", {"enabled": False}, partial=True) == {
        "enabled": "0"
    }
    # Both names: 26.1 reads ``disabled``, 26.7 ``enabled`` (each drops the other).
    assert vendor_body("opnsense", "static_route", {"enabled": False}, partial=True) == {
        "disabled": "1",
        "enabled": "0",
    }
    assert vendor_body("pfsense", "static_route", {"enabled": False}, partial=True) == {
        "disabled": True
    }


def test_a_new_object_leaves_empty_fields_to_the_vendor() -> None:
    route = {"network": "198.51.100.0/24", "gateway": "LAN_GW", "description": None}
    assert vendor_body("opnsense", "static_route", {**route, "enabled": True}) == {
        "disabled": "0",
        "enabled": "1",
        "network": "198.51.100.0/24",
        "gateway": "LAN_GW",
    }


# ─── OPNsense shaper bodies ──────────────────────────────────────────────────


def test_opnsense_pipe_body() -> None:
    assert vendor_body("opnsense", "shaper_pipe", PIPE) == {
        "enabled": "1",
        "bandwidth": "100",
        "bandwidthMetric": "Mbit",
        "mask": "none",
        "description": "wan down",
    }
    with_delay = vendor_body("opnsense", "shaper_pipe", {**PIPE, "delay_ms": 20, "mask": "source"})
    assert (with_delay["delay"], with_delay["mask"]) == ("20", "src-ip")
    assert "interface" not in with_delay  # OpenWrt's; an OPNsense pipe has none


def test_opnsense_queue_body() -> None:
    assert vendor_body("opnsense", "shaper_queue", QUEUE) == {
        "enabled": "1",
        "pipe": "p-1",
        "weight": "60",
        "description": "voip",
    }


def test_opnsense_rule_body() -> None:
    assert vendor_body("opnsense", "shaper_rule", RULE) == {
        "enabled": "1",
        "sequence": "1",
        "interface": "wan",
        "proto": "udp",
        "source": "any",
        "destination": "198.51.100.0/24",
        "target": "q-1",
        "direction": "out",
        "description": "voip out",
    }


@pytest.mark.parametrize(
    ("given", "sent"),
    [
        ({"target_pipe": "p-1", "target_queue": ""}, {"target": "p-1"}),
        ({"target_pipe": "p-1"}, {"target": "p-1"}),
        ({"protocol": "any"}, {"proto": "ip"}),
        ({"direction": "both"}, {"direction": ""}),
        ({"direction": "in"}, {"direction": "in"}),
        ({"target_queue": ""}, {"target": ""}),
    ],
)
def test_opnsense_rule_edits(given: dict[str, Any], sent: dict[str, Any]) -> None:
    assert vendor_body("opnsense", "shaper_rule", given, partial=True) == sent


# ─── OPNsense shaper adapter ─────────────────────────────────────────────────


def _opnsense() -> tuple[OPNsenseAdapter, AsyncMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize(
    ("method", "body", "missing"),
    [
        ("create_shaper_pipe", {**PIPE, "description": ""}, "a description"),
        ("create_shaper_queue", {**QUEUE, "pipe": ""}, "its pipe"),
        ("create_shaper_queue", {**QUEUE, "description": " "}, "a description"),
        ("create_shaper_rule", {**RULE, "target_queue": ""}, "a pipe or queue"),
    ],
)
async def test_opnsense_refuses_what_its_model_would_reject(
    method: str, body: dict[str, Any], missing: str
) -> None:
    adapter, api = _opnsense()
    kind = method.removeprefix("create_")
    result = await getattr(adapter, method)(vendor_body("opnsense", kind, body))
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert missing in (result.error or "")
    assert not api.method_calls


async def test_opnsense_pipe_reader_uses_the_model_unit() -> None:
    adapter, api = _opnsense()
    api.get_shaper_pipes.return_value = {
        "rows": [{"uuid": "p-1", "bandwidth": "100", "bandwidthMetric": "Mbit"}]
    }
    (pipe,) = (await adapter.get_shaper_pipes()).data["pipes"]
    assert (pipe["bandwidth"], pipe["bandwidth_metric"]) == (100, "Mbit")


async def test_opnsense_rule_reader_tells_queues_from_pipes() -> None:
    adapter, api = _opnsense()
    api.get_shaper_queues.return_value = {"rows": [{"uuid": "q-1", "pipe": "p-1"}]}
    api.get_shaper_rules.return_value = {
        "rows": [
            {"uuid": "r-1", "proto": "udp", "target": "q-1", "%target": "voip"},
            {"uuid": "r-2", "proto": "ip", "target": "p-1", "%target": "wan down"},
        ]
    }
    rules = (await adapter.get_shaper_rules()).data["rules"]
    assert [(r["protocol"], r["target_queue"], r["target_pipe"]) for r in rules] == [
        ("udp", "q-1", ""),
        ("ip", "", "p-1"),
    ]


async def test_opnsense_rule_reader_survives_unreadable_queues() -> None:
    adapter, api = _opnsense()
    api.get_shaper_queues.side_effect = RuntimeError("boom")
    api.get_shaper_rules.return_value = {"rows": [{"uuid": "r-1", "target": "q-1"}]}
    (rule,) = (await adapter.get_shaper_rules()).data["rules"]
    assert rule["target_pipe"] == "q-1"


# ─── OpenWrt SQM ─────────────────────────────────────────────────────────────


def _openwrt(*sections: dict[str, Any]) -> tuple[OpenWRTAdapter, FakeUci]:
    fake = FakeUci({"sqm": [dict(s) for s in sections]})
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = fake  # type: ignore[assignment]
    adapter._capabilities["sqm"] = True
    # what the router has, already read (the adapter reads its package list once)
    adapter._capabilities_checked = True
    return adapter, fake


async def test_sqm_pipe_gets_kbit_and_its_interface() -> None:
    adapter, fake = _openwrt()
    result = await adapter.create_shaper_pipe({**PIPE, "interface": "wan"})
    assert result.success, result.error
    queue = fake.packages["sqm"][-1]
    assert (queue["interface"], queue["download"], queue["upload"], queue["comment"]) == (
        "wan",
        "100000",
        "100000",
        "wan down",
    )


@pytest.mark.parametrize("interface", [None, "", "  "])
async def test_sqm_pipe_needs_an_interface(interface: str | None) -> None:
    adapter, fake = _openwrt()
    result = await adapter.create_shaper_pipe({**PIPE, "interface": interface})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert fake.packages["sqm"] == [] and not fake.commits


async def test_sqm_edit_converts_the_unit_and_keeps_the_description() -> None:
    adapter, fake = _openwrt(
        {".type": "queue", "interface": "wan", "download": "1000", "upload": "1000"}
    )
    (pipe,) = (await adapter.get_shaper_pipes()).data["pipes"]
    result = await adapter.update_shaper_pipe(
        pipe["id"], {"bandwidth": 2, "bandwidth_metric": "Gbit", "description": "fibre"}
    )
    assert result.success, result.error
    queue = fake.packages["sqm"][0]
    assert (queue["download"], queue["upload"], queue["comment"]) == (
        "2000000",
        "2000000",
        "fibre",
    )


async def test_sqm_edit_cannot_clear_the_interface() -> None:
    adapter, fake = _openwrt({".type": "queue", "interface": "wan"})
    (pipe,) = (await adapter.get_shaper_pipes()).data["pipes"]
    result = await adapter.update_shaper_pipe(pipe["id"], {"interface": ""})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert fake.packages["sqm"][0]["interface"] == "wan"


# ─── the gateway service translates at apply time ────────────────────────────


class _Adapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str):
        async def call(*args: Any) -> Any:
            self.calls.append((name, args))
            return SimpleNamespace(success=True, data={}, error=None, message="ok")

        return call


@pytest.mark.parametrize(
    ("method", "args", "adapter_call", "kind", "body"),
    [
        ("create_live_shaper_pipe", (), "create_shaper_pipe", "shaper_pipe", PIPE),
        (
            "update_live_shaper_pipe",
            ("u-1",),
            "update_shaper_pipe",
            "shaper_pipe",
            {"bandwidth": 5},
        ),
        ("create_live_shaper_queue", (), "create_shaper_queue", "shaper_queue", QUEUE),
        (
            "update_live_shaper_queue",
            ("u-2",),
            "update_shaper_queue",
            "shaper_queue",
            {"weight": 5},
        ),
        ("create_live_shaper_rule", (), "create_shaper_rule", "shaper_rule", RULE),
        (
            "update_live_shaper_rule",
            ("u-3",),
            "update_shaper_rule",
            "shaper_rule",
            {"target_pipe": "p-2"},
        ),
        (
            "update_live_static_route",
            ("u-4",),
            "update_static_route",
            "static_route",
            {"description": "lab"},
        ),
    ],
)
async def test_the_service_sends_the_vendor_body(
    monkeypatch, method: str, args: tuple[Any, ...], adapter_call: str, kind: str, body: Any
) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    adapter = _Adapter()
    gateway = SimpleNamespace(id=uuid4(), vendor="opnsense")

    async def gateway_write(*_a: Any, payload: dict[str, Any], perform, **_kw: Any) -> Any:
        assert payload == body  # staged and audited in the API's shape
        return await perform(gateway, adapter)

    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    monkeypatch.setattr(service, "_write_result", lambda result: result)
    await getattr(service, method)(uuid4(), uuid4(), *args, body)
    ((name, call_args),) = adapter.calls
    assert name == adapter_call
    partial = method.startswith("update")
    assert call_args[-1] == vendor_body("opnsense", kind, body, partial=partial)
    assert call_args[:-1] == args
    if partial:
        assert "enabled" not in call_args[-1] and "disabled" not in call_args[-1]
