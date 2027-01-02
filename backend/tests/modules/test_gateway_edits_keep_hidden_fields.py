# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit on the gateway page changes what the operator changed, and nothing else.

The edit dialogs send their whole form, and a field they do not show was written anyway,
made up like that of a new row (E111, E209, E210). The tests send what the dialog sends:
for a port forward its form and the row it opened. Addresses are documentation ranges.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.pfsense import client as client_mod
from app.modules.firewall import gateway_api
from app.modules.firewall.schemas import PortForwardUpdateRequest
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter
from tests.modules.test_gateway_stale_edits import _Adapter, _as_page, _service

FORWARDS = "/firewall/nat/port_forwards"
HOSTS = "/services/dns_resolver/host_overrides"

# A forward on a second public address, switched off, with its linked rule and both
# address families: none of it is in the dialog, or (off) the row did not say it.
PF_FORWARD: dict[str, Any] = {
    "interface": "wan",
    "ipprotocol": "inet46",
    "protocol": "tcp/udp",
    "source": "LAN_ADMINS",
    "source_port": None,
    "destination": "203.0.113.9",
    "destination_port": "8443",
    "target": "192.0.2.50",
    "local_port": "443",
    "disabled": True,
    "associated_rule_id": "nat_65f0c1",
    "descr": "web",
}

# As the OPNsense adapter lists a d_nat rule (NormalizedPortForward).
OPN_FORWARD: dict[str, Any] = {
    "uuid": "pf-1",
    "enabled": True,
    "interface": "wan",
    "protocol": "tcp",
    "source_net": "",
    "source_port": "",
    "destination_net": "203.0.113.9",
    "destination_port": "8443",
    "target_ip": "192.0.2.50",
    "target_port": "443",
    "description": "web",
    "log": True,
    "raw": {"uuid": "pf-1", "ipprotocol": "inet", "source.not": "0"},
}


@pytest.fixture(autouse=True)
def _writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


def _form(row: dict[str, Any], **changed: Any) -> dict[str, Any]:
    """The port forward dialog's form for ``row`` (PortForwardFormDialog), as edited."""

    def first(*names: str) -> Any:
        return next((row[n] for n in names if row.get(n)), "")

    return {
        "interface": first("interface") or "wan",
        "protocol": first("protocol") or "tcp",
        "source_net": first("source_net", "src_address", "source"),
        "source_port": first("source_port", "src_port"),
        "destination_port": first("destination_port", "dst_port", "port"),
        "target_ip": first("target_ip", "target"),
        # The dialog leaves pfSense's local port empty, and it is required: the operator
        # types it again.
        "target_port": first("target_port", "local_port"),
        "description": first("description"),
        "enabled": row.get("enabled") is not False,
        **changed,
    }


async def _save(service: Any, row: dict[str, Any], **changed: Any) -> Any:
    body = PortForwardUpdateRequest.model_validate({**_form(row, **changed), "opened": row})
    user = SimpleNamespace(organization_id=uuid4())
    return await gateway_api.update_port_forward(uuid4(), row["uuid"], body, user, service)


async def _edit_pfsense(
    monkeypatch: pytest.MonkeyPatch, held: dict[str, Any], **changed: Any
) -> dict[str, Any]:
    """The forward pfSense holds after the operator saved the dialog."""
    box = FakePfSense(indexed={FORWARDS: [copy.deepcopy(held)]})
    service, gw = _service(monkeypatch, "pfsense", make_adapter(box))
    (row,) = _as_page(gw, "port_forward", [{**held, "id": 0}])
    result = await _save(service, row, **changed)
    assert result.success, result.error
    return box.indexed[FORWARDS][0]


async def _edit_opnsense(
    monkeypatch: pytest.MonkeyPatch, held: dict[str, Any], **changed: Any
) -> dict[str, Any]:
    """The body OPNsense's setRule gets for the operator's edit."""
    adapter = _Adapter({"get_port_forwards": {"port_forwards": [held], "count": 1}})
    service, gw = _service(monkeypatch, "opnsense", adapter)
    (row,) = _as_page(gw, "port_forward", {"port_forwards": [held], "count": 1})
    result = await _save(service, row, **changed)
    assert result.success, result.error
    [(name, (vendor_id, body))] = adapter.writes
    assert (name, vendor_id) == ("update_port_forward", "pf-1")
    return body


# ── E111: port forwards ──────────────────────────────────────────────────


def test_a_pfsense_forward_that_is_off_reads_as_off(monkeypatch) -> None:
    """E111: pfSense says ``disabled``; the page reads ``enabled`` and showed it on."""
    _, gw = _service(monkeypatch, "pfsense", _Adapter({}))
    off, on = _as_page(gw, "port_forward", [PF_FORWARD, {**PF_FORWARD, "disabled": False}])

    assert (off["enabled"], on["enabled"]) == (False, True)


async def test_a_new_description_changes_only_the_description_on_pfsense(monkeypatch) -> None:
    """E111: it switched the forward on, moved it to the WAN's own address and made its
    address family and its linked rule up again."""
    held = await _edit_pfsense(monkeypatch, PF_FORWARD, description="web 2")

    assert held == {**PF_FORWARD, "descr": "web 2"}


async def test_a_new_description_changes_only_the_description_on_opnsense(monkeypatch) -> None:
    """E111: the body also moved the destination and set ``pass``, which lets the traffic
    past the interface's own rules."""
    body = await _edit_opnsense(monkeypatch, OPN_FORWARD, description="web 2")

    assert body == {"descr": "web 2", "disabled": "0"}


async def test_saving_the_dialog_unchanged_changes_nothing(monkeypatch) -> None:
    """E111."""
    assert await _edit_pfsense(monkeypatch, PF_FORWARD) == PF_FORWARD
    assert await _edit_opnsense(monkeypatch, OPN_FORWARD) == {"disabled": "0"}


async def test_switching_a_forward_on_is_still_written(monkeypatch) -> None:
    """E111: an edit may say ``enabled``, whatever the row says. (One for both versions with
    a rule of its own would stay off: test_pfsense_one_ip_version_a_rule.py.)"""
    ipv4 = {**PF_FORWARD, "ipprotocol": "inet"}
    held = await _edit_pfsense(monkeypatch, ipv4, enabled=True)

    assert held == {**ipv4, "disabled": False}


async def test_a_forward_with_no_protocol_keeps_it(monkeypatch) -> None:
    """E111: the dialog shows an empty protocol as TCP; that is not the operator's
    choice, and a forward for every protocol became one for TCP."""
    any_protocol = {**PF_FORWARD, "protocol": None}

    held = await _edit_pfsense(monkeypatch, any_protocol, description="web 2")

    assert held == {**any_protocol, "descr": "web 2"}


@pytest.mark.parametrize(
    ("destination", "after"),
    [("wan:ip", "opt1:ip"), ("203.0.113.9", "203.0.113.9"), ("any", "any")],
)
async def test_a_pfsense_forward_that_moves_takes_the_interfaces_own_address_along(
    monkeypatch, destination: str, after: str
) -> None:
    """E111: "WAN address" means nothing on another interface; a destination the operator
    set stays theirs."""
    held = await _edit_pfsense(
        monkeypatch, {**PF_FORWARD, "destination": destination}, interface="opt1"
    )

    assert (held["interface"], held["destination"]) == ("opt1", after)


@pytest.mark.parametrize(
    ("destination", "after"), [("wanip", {"network": "opt1ip"}), ("203.0.113.9", None)]
)
async def test_an_opnsense_forward_that_moves_takes_the_interfaces_own_address_along(
    monkeypatch, destination: str, after: dict[str, str] | None
) -> None:
    """E111, on OPNsense."""
    body = await _edit_opnsense(
        monkeypatch, {**OPN_FORWARD, "destination_net": destination}, interface="opt1"
    )

    assert (body["interface"], body.get("destination")) == ("opt1", after)
    assert "pass" not in body


@pytest.mark.parametrize(
    ("target", "family"),
    [("192.0.2.51", None), ("2001:db8::51", "inet6"), ("WEB_SERVERS", None)],
)
async def test_the_address_family_follows_only_a_target_of_another_family(
    monkeypatch, target: str, family: str | None
) -> None:
    """E111: it was sent on every edit, as IPv4 for an alias."""
    body = await _edit_opnsense(monkeypatch, OPN_FORWARD, target_ip=target)

    assert (body["target"], body.get("ipprotocol")) == (target, family)


async def test_a_changed_source_and_port_reach_opnsense_in_its_own_shape(monkeypatch) -> None:
    """E111: what the operator did change is still written."""
    body = await _edit_opnsense(
        monkeypatch, OPN_FORWARD, source_net="198.51.100.0/24", destination_port="9443"
    )

    assert body["source"] == {"network": "198.51.100.0/24"}
    assert body["destination"] == {"port": "9443"}


async def test_an_edit_by_api_without_the_row_sends_what_it_names(monkeypatch) -> None:
    """E111: a caller that sends no ``opened`` gets its fields written, and the schema's
    defaults for a new forward (on, TCP, WAN) are not among them."""
    adapter = _Adapter({})
    service, _ = _service(monkeypatch, "opnsense", adapter)
    body = PortForwardUpdateRequest(
        destination_port="8443", target_ip="192.0.2.50", target_port="443"
    )
    user = SimpleNamespace(organization_id=uuid4())

    await gateway_api.update_port_forward(uuid4(), "pf-1", body, user, service)

    [(_, (_, sent))] = adapter.writes
    assert sent == {
        "destination": {"port": "8443"},
        "target": "192.0.2.50",
        "local-port": "443",
        "ipprotocol": "inet",
    }


async def test_other_vendors_get_only_the_changed_fields(monkeypatch) -> None:
    """E111, on OpenWrt: the same form, the gateway API's own field names."""
    held = {
        "id": "fwd-1",
        "uuid": "fwd-1",
        "interface": "wan",
        "protocol": "tcp udp",
        "destination_port": "8443",
        "target_ip": "192.0.2.50",
        "target_port": "443",
        "description": "web",
        "enabled": True,
    }
    adapter = _Adapter({"get_port_forwards": [held]})
    service, gw = _service(monkeypatch, "openwrt", adapter)
    (row,) = _as_page(gw, "port_forward", [held])

    await _save(service, row, target_port="444")

    [(_, (_, sent))] = adapter.writes
    assert sent == {"target_port": "444", "enabled": True}


# ── E209: a pfSense host override with several addresses ─────────────────


@pytest.mark.parametrize(
    ("server", "after"),
    [
        ("192.0.2.20", ["192.0.2.20", "2001:db8::20"]),  # only the description was edited
        ("192.0.2.99", ["192.0.2.99", "2001:db8::20"]),
        ("2001:db8::20", ["2001:db8::20"]),
    ],
)
async def test_a_host_override_edit_keeps_the_addresses_the_page_does_not_show(
    monkeypatch, server: str, after: list[str]
) -> None:
    """E209: the page shows the first address, and an edit left only that one."""
    held = {
        "host": "nas",
        "domain": "lab.invalid",
        "ip": ["192.0.2.20", "2001:db8::20"],
        "descr": "",
        "aliases": [],
    }
    box = FakePfSense(indexed={HOSTS: [copy.deepcopy(held)]})
    service, _ = _service(monkeypatch, "pfsense", make_adapter(box))
    from app.modules.firewall.gateway_tables import table_rows

    (row,) = table_rows([{**held, "id": 0}], "overrides", vendor="pfsense")
    form = {
        "hostname": "nas",
        "domain": "lab.invalid",
        "server": server,
        "description": "files",
        "enabled": True,
    }

    result = await service.update_live_dns_override(uuid4(), uuid4(), row["uuid"], form)

    assert result.success, result.error
    assert box.indexed[HOSTS][0] == {**held, "ip": after, "descr": "files"}


# ── E210: an OPNsense alias's address family ─────────────────────────────


@pytest.mark.parametrize("proto", [None, "IPv6"])
async def test_an_alias_edit_sends_the_address_family_only_when_asked(
    monkeypatch, proto: str | None
) -> None:
    """E210: the dialog has no field for a GeoIP alias's family, and an edit cleared it."""
    adapter = _Adapter({})
    service, _ = _service(monkeypatch, "opnsense", adapter)
    form = {"name": "geo", "alias_type": "geoip", "content": ["NL"], "enabled": True}

    await service.update_live_alias(uuid4(), uuid4(), "a-1", {**form, "proto": proto})
    await service.create_live_alias(uuid4(), uuid4(), {**form, "proto": proto})

    (_, (_, edit)), (_, (new,)) = adapter.writes
    assert edit.get("proto") == proto and ("proto" in edit) == (proto is not None)
    assert new["proto"] == (proto or "")
