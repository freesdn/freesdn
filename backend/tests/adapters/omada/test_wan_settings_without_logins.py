# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1616: the WAN and dynamic DNS settings of an Omada site, read where the controller has
them, and none of their logins.

``setting/wan`` and the three paths below it are in no route list, of 5.15.24.18 nor of
6.3.0.111, and answered -1600 on the lab controller (2026-12-29): a gateway's stored
configuration had four empty parts. The answer below has the field names of the controllers'
own classes (``WanNetworksVO``, ``DdnsVO`` and what they hold).
"""

from __future__ import annotations

import copy
import logging
from typing import Any

import httpx
import pytest

from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
    _page,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

LOGIN = {"userName": "n9-login-1", "password": "n9-login-2"}
WAN: dict[str, Any] = {
    "enable": True,
    "portUuids": ["port-1", "port-2"],
    "supportLoadBalance": True,
    "wanPortSettings": [
        {
            "portUuid": "port-1",
            "wanPortIpv4Setting": {
                "proto": 2,
                "ipv4Pppoe": {**LOGIN, "serviceName": "fibre", "mtu": 1492},
                "ipv4L2tp": {**LOGIN, "server": "192.0.2.7"},
                "ipv4Pptp": {**LOGIN, "server": "192.0.2.8"},
                "ipv4Pppoa": {**LOGIN, "ipaddr": "192.0.2.9"},
                "ipv4Dhcp": {
                    "dns1": "192.0.2.53",
                    "dhcpOptions": [{"code": 61, "type": 1, "value": "n9-login-3"}],
                },
            },
            "wanPortIpv6Setting": {"ipv6Pppoe": dict(LOGIN)},
            "dslSetting": {"vpi": 1, "merUsername": "n9-login-4", "merPassword": "n9-login-5"},
        }
    ],
    "usbLteSettings": [
        {
            "pin": "7351",
            "manuallyConfig": {"apn": "net", "username": "n9-login-6", "password": "n9-login-7"},
        }
    ],
    "lteWanSettings": [
        {"apnProfile": {"apn": "net", "username": "n9-login-8", "password": "n9-login-9"}}
    ],
    "wanLoadBalance": {
        "weight": [1, 1],
        "appOptRouting": True,
        "linkBackup": True,
        "primaryWan": "port-1",
        "backupWan": "port-2",
        "mode": 1,
    },
}
DDNS = {
    "id": "ddns-1",
    "domainName": "branch.example.org",
    "username": "n9-login-a",
    "password": "n9-login-b",
    "updateUrl": "https://ddns.example.org/n9-login-c/update",
}


class _Omada(FakeLanController):
    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == f"/sites/{SITE}/setting/wan/networks":
            return _ok(copy.deepcopy(WAN))
        if path == f"/sites/{SITE}/setting/service/ddns":
            return _ok(_page([DDNS], params))
        return super().route(path, params)


@pytest.fixture
def omada(monkeypatch: pytest.MonkeyPatch) -> _Omada:
    controller = _Omada()
    _install(monkeypatch, controller)  # type: ignore[arg-type]
    return controller


async def test_a_gateways_configuration_has_its_wan_settings_and_no_login(
    omada: _Omada, caplog: pytest.LogCaptureFixture
) -> None:
    """E1616: the four parts were empty. What this gives is stored as it is."""
    caplog.set_level(logging.DEBUG)
    config = await (await _adapter())._get_gateway_config("02-00-00-00-02-00")

    [port] = config["wan_status"]["wanPortSettings"]
    pppoe = port["wanPortIpv4Setting"]["ipv4Pppoe"]
    assert pppoe == {"userName": "***", "password": "***", "serviceName": "fibre", "mtu": 1492}
    assert port["wanPortIpv4Setting"]["ipv4Dhcp"] == {"dns1": "192.0.2.53", "dhcpOptions": "***"}
    assert port["dslSetting"] == {"vpi": 1, "merUsername": "***", "merPassword": "***"}
    assert config["wan_status"]["usbLteSettings"][0]["pin"] == "***"
    # What the gateway's model can do is no setting.
    assert "supportLoadBalance" not in config["wan_status"]
    [account] = config["ddns_config"]["accounts"]
    hidden = dict.fromkeys(("username", "password", "updateUrl"), "***")
    assert account == {"id": "ddns-1", "domainName": "branch.example.org", **hidden}
    assert config["wan_failover"] == {
        "linkBackup": True,
        "primaryWan": "port-1",
        "backupWan": "port-2",
        "mode": 1,
    }
    assert config["wan_load_balance"] == {"weight": [1, 1], "appOptRouting": True}
    for text in (repr(config), caplog.text):
        assert "n9-login" not in text and "7351" not in text


async def test_a_site_with_one_wan_port_shares_no_load(
    omada: _Omada, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1616."""
    monkeypatch.setitem(WAN, "wanLoadBalance", None)
    adapter = await _adapter()
    assert (await adapter.get_wan_status())["portUuids"] == ["port-1", "port-2"]
    assert await adapter.get_wan_failover_config() == {}
    assert await adapter.get_wan_load_balance_config() == {}


async def test_the_dynamic_dns_accounts_are_not_changed(omada: _Omada) -> None:
    """E1616: the write went to a path that no controller has."""
    adapter = await _adapter()
    before = len(omada.requests)

    answer = await adapter.update_ddns_config({"accounts": []})

    assert (answer.success, answer.error_code) == (False, "NOT_SUPPORTED")
    assert "Nothing was sent. Change them on the controller." in str(answer.error)
    assert [r for r in omada.requests[before:] if r.method != "GET"] == []
