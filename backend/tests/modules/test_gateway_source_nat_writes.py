# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gateway source NAT writes reach OPNsense and OpenWrt in their own terms.

OpenWrt read only UCI names, so a rule from the gateway API was written without
``src_dip``, the address fw4 rewrites the source to, and fw4 skips such a
section (``/usr/share/ucode/fw4.uc`` on the lab OpenWrt 25.12): the rule did
nothing. OPNsense got ``enabled`` as a JSON boolean, which its MVC model reads
as "1" or "" (false failed validation), and ``null`` for every unset field.
Addresses are documentation ranges.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import SourceNATRuleRequest
from tests.adapters.test_openwrt_section_identity import FakeUci

RULE = SourceNATRuleRequest(
    interface="wan",
    protocol="tcp",
    source_net="192.168.1.0/24",
    destination_net="198.51.100.0/24",
    destination_port="443",
    target="203.0.113.7",
    description="office egress",
).model_dump()

# What the gateway dialog sends: protocol empty, no ports, no destination.
DIALOG = SourceNATRuleRequest(
    interface="wan",
    protocol="",
    source_net="192.168.1.0/24",
    destination_net="",
    target="203.0.113.7",
    description="",
    enabled=True,
).model_dump()


# ─── OPNsense body ───────────────────────────────────────────────────────────


def test_opnsense_body_keeps_the_api_names_with_its_boolean() -> None:
    assert vendor_body("opnsense", "source_nat", RULE) == {
        "enabled": "1",
        "interface": "wan",
        "protocol": "tcp",
        "source_net": "192.168.1.0/24",
        "destination_net": "198.51.100.0/24",
        "destination_port": "443",
        "target": "203.0.113.7",
        "description": "office egress",
    }


def test_opnsense_body_leaves_out_empty_fields_and_says_disabled() -> None:
    body = vendor_body("opnsense", "source_nat", {**DIALOG, "target": "", "enabled": False})
    assert body == {"enabled": "0", "interface": "wan", "source_net": "192.168.1.0/24"}


# ─── OpenWrt ─────────────────────────────────────────────────────────────────


def _openwrt(*sections: dict[str, Any]) -> tuple[OpenWRTAdapter, FakeUci]:
    fake = FakeUci({"firewall": [dict(s) for s in sections]})
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = fake  # type: ignore[assignment]
    return adapter, fake


ZONE = {".type": "zone", "name": "wan"}


async def test_openwrt_rule_from_the_api_rewrites_to_the_target() -> None:
    adapter, fake = _openwrt(ZONE)
    result = await adapter.create_source_nat_rule(vendor_body("openwrt", "source_nat", RULE))
    assert result.success, result.error
    assert fake.packages["firewall"][-1] == {
        ".type": "redirect",
        "target": "SNAT",
        "src": "lan",
        "dest": "wan",
        "proto": "tcp",
        "src_ip": "192.168.1.0/24",
        "dest_ip": "198.51.100.0/24",
        "dest_port": "443",
        "src_dip": "203.0.113.7",
        "name": "office egress",
        "enabled": "1",
    }
    assert fake.commits == ["firewall"]


async def test_openwrt_rule_from_the_dialog_matches_all_protocols() -> None:
    adapter, fake = _openwrt(ZONE)
    assert (await adapter.create_source_nat_rule(DIALOG)).success
    section = fake.packages["firewall"][-1]
    assert (section["proto"], section["src_dip"]) == ("all", "203.0.113.7")
    assert "dest_ip" not in section and "name" not in section


async def test_any_is_no_match_on_openwrt() -> None:
    adapter, fake = _openwrt(ZONE)
    rule = {**RULE, "protocol": "any", "destination_net": "any", "destination_port": None}
    assert (await adapter.create_source_nat_rule(rule)).success
    section = fake.packages["firewall"][-1]
    assert section["proto"] == "all"
    assert "dest_ip" not in section and "dest_port" not in section


async def test_uci_names_from_older_callers_still_work() -> None:
    adapter, fake = _openwrt(ZONE)
    rule = {"dest": "wan", "src_ip": "192.168.1.0/24", "src_dip": "203.0.113.7", "name": "old"}
    assert (await adapter.create_source_nat_rule(rule)).success
    section = fake.packages["firewall"][-1]
    assert (section["dest"], section["src_ip"], section["src_dip"], section["proto"]) == (
        "wan",
        "192.168.1.0/24",
        "203.0.113.7",
        "all",
    )


@pytest.mark.parametrize("target", ["", None, "SNAT"])
async def test_openwrt_refuses_a_rule_fw4_would_skip(target: str | None) -> None:
    adapter, fake = _openwrt(ZONE)
    result = await adapter.create_source_nat_rule({**DIALOG, "target": target})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert "translated address" in (result.error or "")
    assert fake.packages["firewall"] == [ZONE] and not fake.commits


SNAT = {
    ".type": "redirect",
    "target": "SNAT",
    "src": "lan",
    "dest": "wan",
    "proto": "tcp",
    "src_ip": "192.168.1.0/24",
    "dest_port": "443",
    "src_dip": "203.0.113.7",
    "name": "office egress",
}


async def test_openwrt_reads_back_the_translated_address() -> None:
    adapter, _ = _openwrt(ZONE, SNAT)
    (row,) = (await adapter.get_source_nat_rules()).data["rules"]
    assert (row["src_dip"], row["src_ip"], row["dest_port"]) == (
        "203.0.113.7",
        "192.168.1.0/24",
        "443",
    )


async def test_openwrt_edit_reads_the_api_names_and_clears_what_it_empties() -> None:
    adapter, fake = _openwrt(ZONE, SNAT)
    (row,) = (await adapter.get_source_nat_rules()).data["rules"]
    # As the API sends an edit: only the fields the caller set.
    edit = {"target": "203.0.113.9", "destination_port": "", "protocol": "any"}
    result = await adapter.update_source_nat_rule(row["id"], edit)
    assert result.success, result.error
    section = fake.packages["firewall"][1]
    assert (section["src_dip"], section["proto"], section["src_ip"]) == (
        "203.0.113.9",
        "all",
        "192.168.1.0/24",
    )
    assert "dest_port" not in section


async def test_openwrt_edit_of_a_read_back_row_keeps_the_translated_address() -> None:
    adapter, fake = _openwrt(ZONE, SNAT)
    (row,) = (await adapter.get_source_nat_rules()).data["rules"]
    # The row carries ``target: SNAT`` and the name twice. A rename changes both:
    # since c56b48b9b names that disagree are refused, not settled by ``description``.
    renamed = {**row, "description": "renamed", "name": "renamed"}
    result = await adapter.update_source_nat_rule(row["id"], renamed)
    assert result.success, result.error
    section = fake.packages["firewall"][1]
    assert (section["src_dip"], section["name"], section["target"]) == (
        "203.0.113.7",
        "renamed",
        "SNAT",
    )


@pytest.mark.parametrize("edit", [{"target": ""}, {"interface": ""}])
async def test_openwrt_edit_cannot_strip_what_fw4_needs(edit: dict[str, Any]) -> None:
    adapter, fake = _openwrt(ZONE, SNAT)
    (row,) = (await adapter.get_source_nat_rules()).data["rules"]
    result = await adapter.update_source_nat_rule(row["id"], edit)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert fake.packages["firewall"][1] == SNAT and not fake.commits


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
    ("method", "args", "adapter_call"),
    [
        ("create_live_source_nat_rule", (), "create_source_nat_rule"),
        ("update_live_source_nat_rule", ("u-1",), "update_source_nat_rule"),
    ],
)
@pytest.mark.parametrize("vendor", ["opnsense", "openwrt"])
async def test_the_service_sends_the_vendor_body(
    monkeypatch, method: str, args: tuple[Any, ...], adapter_call: str, vendor: str
) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    adapter = _Adapter()
    gateway = SimpleNamespace(id=uuid4(), vendor=vendor)

    async def gateway_write(*_a: Any, payload: dict[str, Any], perform, **_kw: Any) -> Any:
        assert payload == RULE  # staged and audited in the API's shape
        return await perform(gateway, adapter)

    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    monkeypatch.setattr(service, "_write_result", lambda result: result)
    await getattr(service, method)(uuid4(), uuid4(), *args, RULE)
    ((name, call_args),) = adapter.calls
    assert name == adapter_call
    partial = method.startswith("update")  # edits carry only the fields sent
    assert call_args[-1] == vendor_body(vendor, "source_nat", RULE, partial=partial)
    assert call_args[:-1] == args
