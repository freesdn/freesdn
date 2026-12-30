# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1127: what a controller stores of a part of a location, of a gateway port, of the WAN.

The stand-in answers as the request classes of Omada 5.15.24.18 and 6.3.0.111 read (their
programs were read 2026-12-29; no access point and no gateway hangs on the lab, so no write
was recorded): ``location`` is replaced whole; so is a port in the port list of a gateway,
which knows no ``poeMode``; the address of the ports takes one, and keeps of a port only the
six values of ``_KEPT_ANYWAY`` that are not sent; and no version has ``setting/wan``."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from tests.adapters.omada.test_device_writes_as_the_controller_takes_them import (
    AP,
    MAC,
    FakeApController,
)
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

GATEWAY = f"/sites/{SITE}/gateways/{MAC}"
_KEPT_ANYWAY = {"flowControl", "pvid", "mirrorEnable", "linkSpeed", "duplex", "status"}


def _port(number: int, **own: Any) -> dict[str, Any]:
    return {
        "port": number,
        "linkSpeed": 3,
        "duplex": 2,
        "supportMirror": True,
        "mirrorEnable": True,
        "mirroredPorts": [2, 3],
        "mirrorMode": 1,
        "pvid": 20,
        "availablePvids": [1, 20],
        "portStat": {"port": number, "name": f"LAN{number}"},
        "flowControl": False,
        "status": 1,
        "loopbackControl": 1,
        "portIsolationEnable": True,
        "bandWidthCtrlType": 1,
        "bandCtrl": {
            "egressEnable": True,
            "egressLimit": 500,
            "ingressEnable": False,
            "ingressLimit": None,
        },
        "stormCtrl": None,
        "dslSettings": None,
        "portSupportPoe": True,
        "poeMode": 1,
        **own,
    }


class FakeGateway(FakeApController):
    """An access point or a gateway, which stores what it is sent as the real one does."""

    def __init__(self) -> None:
        super().__init__()
        self.ports = [_port(4), _port(5, portSupportPoe=False, poeMode=None)]
        self.readable = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path in (GATEWAY, AP) and not self.readable:
            return _err(-1, "General error.")
        if path == GATEWAY:
            return _ok({"mac": MAC, "type": "gateway", "portConfigs": copy.deepcopy(self.ports)})
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if (method, path) == ("PUT", f"{GATEWAY}/ports"):
            rows, poe, kept = [body], body.get("poeMode"), _KEPT_ANYWAY
        elif (method, path) == ("PATCH", GATEWAY):
            rows, poe, kept = body.get("portConfigs", []), None, set()
        else:
            return super().write(method, path, body)
        self.sent.append((method, path, copy.deepcopy(body)))
        for row in rows if self.keeps else []:
            [port] = [p for p in self.ports if p["port"] == row["port"]]
            for key in set(_port(0)) - {"port", "portStat", "availablePvids", "poeMode"}:
                if key.startswith(("support", "portSupport")):
                    continue
                if row.get(key) is not None or key not in kept:
                    port[key] = row.get(key)
            if poe is not None:
                port["poeMode"] = poe
        return _ok(None)


@pytest.fixture()
def gear(monkeypatch: pytest.MonkeyPatch) -> FakeGateway:
    ctrl = FakeGateway()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_new_coordinates_leave_the_address_of_an_access_point(gear) -> None:
    """E1127: the address someone typed on the controller was gone with new coordinates."""
    gear.ap["location"] = {
        "longitude": 1.5,
        "latitude": 2.5,
        "address": "Example Street 1",
        "timestamp": None,
    }

    result = await (await _adapter()).set_ap_location(MAC, 50.5, 4.25)

    assert result.success, result.message
    kept = {"latitude": 50.5, "longitude": 4.25, "address": "Example Street 1"}
    assert gear.sent == [("PATCH", AP, {"location": kept})]
    assert gear.ap["location"] == kept


@pytest.mark.parametrize(("stored", "kept"), [(50.123457, True), (50.1244, False), (None, False)])
async def test_a_rounded_coordinate_is_a_kept_one(gear, monkeypatch, stored, kept) -> None:
    async def read(_self: Any, _site: str, _mac: str) -> dict[str, Any]:
        return {**gear.ap, "location": {"latitude": stored, "longitude": 4.76543}}

    monkeypatch.setattr("app.adapters.omada.client.OmadaApiClient._read_ap", read)
    result = await (await _adapter()).set_ap_location(MAC, 50.12345678, 4.765432)
    assert result.success is kept


async def test_a_location_the_access_point_does_not_keep_is_a_failure(gear) -> None:
    """E1127: one with a satellite receiver stays where that says it is."""
    gear.keeps = False

    result = await (await _adapter()).set_ap_location(MAC, 50.5, 4.25)

    assert not result.success and "did not keep it" in result.error


async def test_poe_of_a_gateway_port_is_switched_and_the_port_stays_as_it_was(gear) -> None:
    """E1127: PoE stayed as it was, and the port lost its mirroring, its limits and its
    isolation."""
    before = copy.deepcopy(gear.ports)

    result = await (await _adapter()).set_gateway_port_poe(MAC, 4, False)

    assert result.success, result.message
    assert gear.ports == [{**before[0], "poeMode": 0}, before[1]]
    [(method, path, body)] = gear.sent
    assert (method, path) == ("PUT", f"{GATEWAY}/ports")
    # Nothing that is only read: not what the port can do, nor how it is.
    assert not {"portStat", "availablePvids", "supportMirror", "portSupportPoe"} & set(body)


async def test_a_limit_that_is_not_in_use_is_not_sent(gear) -> None:
    """E1127: as the controller's page does, which sends the kind of limit that is chosen."""
    gear.ports[0]["bandWidthCtrlType"] = 0

    assert (await (await _adapter()).set_gateway_port_poe(MAC, 4, False)).success

    assert "bandCtrl" not in gear.sent[0][2] and gear.sent[0][2]["bandWidthCtrlType"] == 0


@pytest.mark.parametrize(("port", "word"), [(5, "has no PoE"), (9, "no settings for port 9")])
async def test_a_gateway_port_without_poe_is_refused(gear, port, word) -> None:
    """E1127: refused before anything is sent."""
    result = await (await _adapter()).set_gateway_port_poe(MAC, port, True)

    assert not result.success and word in result.error and "Nothing was sent" in result.error
    assert gear.sent == []


@pytest.mark.parametrize(
    "call",
    [lambda a: a.set_gateway_port_poe(MAC, 4, False), lambda a: a.set_ap_location(MAC, 1.0, 2.0)],
)
async def test_what_could_not_be_read_is_not_written(gear, call) -> None:
    """E1127: without the rest of it, the change would take that away."""
    gear.readable = False

    assert not (await call(await _adapter())).success
    assert gear.sent == []


async def test_poe_the_gateway_does_not_switch_is_a_failure(gear) -> None:
    """E1127: "Success" is no proof: the port is read again."""
    gear.keeps = False

    result = await (await _adapter()).set_gateway_port_poe(MAC, 4, False)

    assert not result.success and "did not keep: poeMode" in result.message


@pytest.mark.parametrize(
    "call",
    [
        lambda a: a.update_wan_config({"mode": "dhcp"}),
        lambda a: a.update_wan_failover_config({"enabled": True}),
        lambda a: a.update_wan_load_balance_config({"enabled": True}),
    ],
)
async def test_wan_settings_are_refused_unsent(gear, call) -> None:
    """E1127: a part of them went to an address no version has."""
    result = await call(await _adapter())

    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert "Nothing was sent" in result.error and "on the controller" in result.error
    assert gear.sent == []
