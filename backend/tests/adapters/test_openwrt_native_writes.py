# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt writes in fw4's own names (the OpenWrt tab's staged changes).

A rule was handed to UCI as it came, so a misspelled source limit was ignored
by fw4 and the rule matched every source; port forwards and source NAT dropped
options they did not know (``src_dip``, the address a forward answers on); and
``"1" if value else "0"`` turned UCI's own "0" (disabled) into "1". A write
now refuses a field it cannot write, and "0" stays disabled. The port forward
reader gives the gateway API's names the meaning its edit dialog sends back.
Addresses are documentation ranges.
"""

from __future__ import annotations

import itertools
from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.openwrt.adapter import OpenWRTAdapter


def _adapter() -> tuple[OpenWRTAdapter, AsyncMock]:
    adapter = OpenWRTAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    # fw4 loads every change: its table gets a new handle on each restart.
    api.get_fw4_table_handle = AsyncMock(side_effect=itertools.count(1))
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def _capture_update(monkeypatch, adapter: OpenWRTAdapter) -> dict[str, Any]:
    sent: dict[str, Any] = {}

    async def uci_update(_config, _type, _uuid, values, _service, **_kw) -> Any:
        sent.update(values)
        return None

    monkeypatch.setattr(adapter, "_uci_update", uci_update)
    return sent


async def test_a_rule_with_a_field_fw4_does_not_read_is_refused() -> None:
    adapter, api = _adapter()
    rule = {"name": "ssh", "src": "wan", "source_ip": "192.0.2.0/24", "target": "ACCEPT"}
    result = await adapter.create_firewall_rule(rule)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert "source_ip" in (result.error or "")
    api.uci_add.assert_not_awaited()


async def test_a_rule_in_fw4_names_is_written_and_stays_disabled() -> None:
    adapter, api = _adapter()
    rule = {
        "name": "ssh",
        "src": "wan",
        "src_ip": "192.0.2.0/24",
        "proto": "tcp",
        "dest_port": "22",
        "target": "ACCEPT",
        "enabled": "0",
    }
    assert (await adapter.create_firewall_rule(rule)).success
    values = api.uci_add.await_args.kwargs["values"]
    assert values == {**rule, "enabled": "0"}


async def test_raw_nft_text_is_not_accepted_for_a_rule() -> None:
    adapter, api = _adapter()
    result = await adapter.create_firewall_rule({"name": "x", "extra": "accept"})
    assert not result.success
    api.uci_add.assert_not_awaited()


async def test_a_rule_edit_refuses_unknown_fields_and_keeps_disabled(monkeypatch) -> None:
    adapter, _api = _adapter()
    sent = _capture_update(monkeypatch, adapter)
    refused = await adapter.update_firewall_rule("u-1", {"src_ipaddr": "192.0.2.9"})
    assert not refused.success and sent == {}
    await adapter.update_firewall_rule("u-1", {"src_ip": "192.0.2.9", "enabled": "0"})
    assert sent == {"src_ip": "192.0.2.9", "enabled": "0"}


async def test_a_native_forward_keeps_its_answering_address_and_disabled() -> None:
    adapter, api = _adapter()
    forward = {
        "name": "sip",
        "src": "wan",
        "proto": "udp",
        "src_dip": "198.51.100.7",
        "src_dport": "5060",
        "dest_ip": "192.168.1.9",
        "enabled": "0",
    }
    assert (await adapter.create_port_forward(forward)).success
    values = api.uci_add.await_args.kwargs["values"]
    assert values["src_dip"] == "198.51.100.7"
    assert values["enabled"] == "0"


async def test_a_forward_with_an_unknown_field_is_refused(monkeypatch) -> None:
    adapter, api = _adapter()
    body = {"src_dport": "5060", "dest_ip": "192.168.1.9", "src_dip_addr": "198.51.100.7"}
    result = await adapter.create_port_forward(body)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    api.uci_add.assert_not_awaited()
    sent = _capture_update(monkeypatch, adapter)
    assert not (await adapter.update_port_forward("u-1", {"src_dip_addr": "x"})).success
    assert sent == {}


async def test_the_reader_gives_the_api_names_their_meaning(monkeypatch) -> None:
    adapter, api = _adapter()
    api.uci_get_all.return_value = {
        "values": {
            "web": {
                ".type": "redirect",
                "target": "DNAT",
                "name": "web",
                "src": "wan",
                "proto": "tcp",
                "src_ip": "203.0.113.0/24",
                "src_port": "1024",
                "src_dport": "8443",
                "dest_ip": "192.168.1.50",
                "dest_port": "443",
            }
        }
    }
    row = (await adapter.get_port_forwards()).data["port_forwards"][0]
    assert (row["source_net"], row["source_port"]) == ("203.0.113.0/24", "1024")
    assert (row["destination_port"], row["target_ip"], row["target_port"]) == (
        "8443",
        "192.168.1.50",
        "443",
    )
    # An edit that sends the row back (only the description changed) keeps
    # every port where it was.
    sent = _capture_update(monkeypatch, adapter)
    edit = {k: row[k] for k in ("source_net", "source_port", "destination_port", "target_port")}
    await adapter.update_port_forward("u-1", {**edit, "description": "web site"})
    assert sent == {
        "src_ip": "203.0.113.0/24",
        "src_port": "1024",
        "src_dport": "8443",
        "dest_port": "443",
        "name": "web site",
    }


@pytest.mark.parametrize("method", ["create_source_nat_rule", "update_source_nat_rule"])
async def test_source_nat_refuses_a_field_it_cannot_write(monkeypatch, method: str) -> None:
    adapter, api = _adapter()
    sent = _capture_update(monkeypatch, adapter)
    body = {"src": "lan", "src_dip": "198.51.100.1", "src_mac": "00:00:5e:00:53:01"}
    if method == "create_source_nat_rule":
        result = await adapter.create_source_nat_rule(body)
    else:
        result = await adapter.update_source_nat_rule("u-1", body)
    assert not result.success and "src_mac" in (result.error or "")
    api.uci_add.assert_not_awaited()
    assert sent == {}


async def test_source_nat_disabled_stays_disabled() -> None:
    adapter, api = _adapter()
    body = {"src": "lan", "dest": "wan", "src_dip": "198.51.100.1", "enabled": "0"}
    assert (await adapter.create_source_nat_rule(body)).success
    assert api.uci_add.await_args.kwargs["values"]["enabled"] == "0"


async def test_a_forward_whose_two_names_disagree_is_refused(monkeypatch) -> None:
    adapter, _api = _adapter()
    sent = _capture_update(monkeypatch, adapter)
    # A row read back carries both names; the edit narrowed fw4's and left the
    # API's empty. The empty one must not win.
    row = {"source_net": "", "src_ip": "203.0.113.0/24", "enabled": True}
    result = await adapter.update_port_forward("u-1", row)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert "source_net and src_ip" in (result.error or "")
    assert sent == {}


async def test_a_misspelled_enabled_sent_as_false_is_refused() -> None:
    adapter, api = _adapter()
    result = await adapter.create_firewall_rule({"name": "x", "src": "wan", "enable": False})
    assert not result.success and "enable" in (result.error or "")
    api.uci_add.assert_not_awaited()


async def test_the_reader_reads_false_as_disabled() -> None:
    adapter, api = _adapter()
    api.uci_get_all.return_value = {
        "values": {
            "web": {".type": "redirect", "target": "DNAT", "enabled": "false", "src_dport": "80"}
        }
    }
    row = (await adapter.get_port_forwards()).data["port_forwards"][0]
    assert row["enabled"] is False


# ─── 26.11 port names; source NAT names that disagree (2026-12-10) ──────────


@pytest.mark.parametrize(
    "body",
    [
        # a 26.11 script: outside 8080 (its source_port) to inside 80
        {"source_port": "8080", "destination_port": "80", "target_ip": "192.168.1.50"},
        # an edit that meant "the inside port is now 8080"
        {"destination_port": "8080"},
        {"source_port": "8080"},
    ],
)
@pytest.mark.parametrize("method", ["create_port_forward", "update_port_forward"])
async def test_the_26_11_port_names_without_target_port_are_refused(
    monkeypatch, method: str, body: dict[str, Any]
) -> None:
    adapter, api = _adapter()
    sent = _capture_update(monkeypatch, adapter)
    if method == "create_port_forward":
        result = await adapter.create_port_forward(body)
    else:
        result = await adapter.update_port_forward("u-1", body)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert "without target_port" in (result.error or "")
    api.uci_add.assert_not_awaited()
    assert sent == {}


async def test_the_gateway_shape_and_fw4_names_still_write(monkeypatch) -> None:
    adapter, api = _adapter()
    gateway = {
        "interface": "wan",
        "protocol": "tcp",
        "source_net": None,
        "source_port": None,
        "destination_port": "8443",
        "target_ip": "192.168.1.50",
        "target_port": "443",
    }
    assert (await adapter.create_port_forward(gateway)).success
    values = api.uci_add.await_args.kwargs["values"]
    assert (values["src_dport"], values["dest_port"]) == ("8443", "443")
    sent = _capture_update(monkeypatch, adapter)
    # the OpenWrt tab's edit, and an empty API name, are not 26.11 bodies; the emptied
    # source port removes that limit (E270: it was skipped and the limit stayed)
    edit = {"src_dport": "9443", "dest_port": "443", "source_port": ""}
    await adapter.update_port_forward("u-1", edit)
    assert sent == {"src_dport": "9443", "dest_port": "443", "src_port": ""}


async def test_a_source_nat_rename_with_the_old_description_is_refused(monkeypatch) -> None:
    adapter, _api = _adapter()
    sent = _capture_update(monkeypatch, adapter)
    # the reader's row, renamed through ``name``, old ``description`` sent back
    row = {"name": "new name", "description": "old name", "src_dip": "198.51.100.1"}
    result = await adapter.update_source_nat_rule("u-1", row)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert "description and name" in (result.error or "")
    assert sent == {}


async def test_a_source_nat_row_read_back_whole_still_writes(monkeypatch) -> None:
    adapter, api = _adapter()
    api.uci_get_all.return_value = {
        "values": {
            "out": {
                ".type": "redirect",
                "target": "SNAT",
                "name": "out",
                "src": "lan",
                "dest": "wan",
                "src_ip": "192.168.1.0/24",
                "src_dip": "198.51.100.1",
                "proto": "all",
            }
        }
    }
    row = (await adapter.get_source_nat_rules()).data["rules"][0]
    assert (row["target"], row["name"], row["description"]) == ("SNAT", "out", "out")
    sent = _capture_update(monkeypatch, adapter)
    body = {k: v for k, v in row.items() if k not in ("id", "uci_name")}
    result = await adapter.update_source_nat_rule("u-1", {**body, "destination_net": "any"})
    assert result is None, result  # the stub's answer: the write was reached
    assert sent["src_dip"] == "198.51.100.1" and sent["name"] == "out"
    assert sent["dest_ip"] == ""  # "any" is no match, as the empty dest_ip
    assert "uci_options" in body and "uci_options" not in sent  # read only, never written
