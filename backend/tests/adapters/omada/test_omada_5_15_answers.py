# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What Omada 5.15 answers where 6.3 answers otherwise (lab 5.15.24.18, 2026-12-21).

5.15 serves 6.3's paths, so FreeSDN writes 6.3's forms to it. It differs in four places:

* a RADIUS profile has no RadSec: ``radSecEnable`` is not read back, and FreeSDN reported
  the profile it had just made as not kept (E107);
* OUI profiles are on Omada Pro only (-44119): FreeSDN went on to the older path and showed
  its "General error." after two retries (E108);
* a LAN to LAN gateway ACL takes only networks (-33601): FreeSDN called the refused write
  one whose outcome is unknown (E109);
* an interface route with ``nextHopIp`` "" is refused (-1001) (E110).
"""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaProOnlyError,
    OmadaUnsettledWriteError,
)
from tests.adapters.omada import test_gateway_acls_on_6_3 as acls
from tests.adapters.omada import test_oui_profiles_on_6_3 as ouis
from tests.adapters.omada import test_radius_profiles_on_6_3 as radius
from tests.adapters.omada import test_static_routes_on_6_3 as routes
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

PRO_ONLY = (
    -44119,
    "This interface applies to the Omada Pro only. Please do not use it for non-Pro "
    "controllers or sites.",
)


class Radius5(radius.FakeRadiusController):
    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        answer = super().write(method, path, body)
        for row in self.profiles.values():
            for server in row["authServer"]:
                server.pop("radSecEnable", None)
        return answer


async def test_a_radius_profile_without_radsec_is_made_and_changed(monkeypatch):
    fake = Radius5()
    _install(monkeypatch, fake)  # type: ignore[arg-type]
    client = (await _adapter())._client

    made = await client.create_radius_profile(SITE, radius._profile())
    await client.update_radius_profile(SITE, made["id"], {"name": "corp-2"})

    (row,) = fake.profiles.values()
    assert row["name"] == "corp-2"
    assert "radSecEnable" not in row["authServer"][0]


async def test_radsec_left_on_is_still_a_failure(monkeypatch):
    class LeftOn(radius.FakeRadiusController):
        def write(self, method: str, path: str, body: Any) -> httpx.Response:
            answer = super().write(method, path, body)
            for row in self.profiles.values():
                row["authServer"][0]["radSecEnable"] = True
            return answer

    _install(monkeypatch, LeftOn())  # type: ignore[arg-type]
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="did not keep: authServer"):
        await client.create_radius_profile(SITE, radius._profile())


class Oui5(ouis.FakeOuiController):
    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == ouis.HOME:
            self.asked.append("home")
            return _err(*PRO_ONLY)
        if path.startswith(ouis.OLDER):
            self.asked.append("older")
            return _err(-1, "General error.")
        return super().route(path, params)


async def test_oui_profiles_say_they_are_on_omada_pro_only(monkeypatch):
    fake = Oui5()
    _install(monkeypatch, fake)  # type: ignore[arg-type]
    client = (await _adapter())._client

    for call in (
        lambda: client.list_oui_profiles(SITE),
        lambda: client.create_oui_profile(SITE, ouis._profile()),
        lambda: client.update_oui_profile(SITE, "oui-1", {"name": "x"}),
        lambda: client.delete_oui_profile(SITE, "oui-1"),
    ):
        with pytest.raises(OmadaProOnlyError, match="on Omada Pro only"):
            await call()

    assert "older" not in fake.asked
    assert fake.sent == [], "nothing is written"


class Acl5(acls.FakeAclController):
    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if (
            path.startswith(acls.HOME)
            and method in ("POST", "PUT")
            and body["direction"]["lanToLan"]
            and body["destinationType"] != 0
        ):
            self.sent.append((method, path, copy.deepcopy(body)))
            return _err(-33601, "Invalid Destination Type.")
        return super().write(method, path, body)


async def test_a_lan_to_lan_rule_takes_only_networks_there(monkeypatch):
    fake = Acl5()
    _install(monkeypatch, fake)  # type: ignore[arg-type]
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="takes only networks .* not type 1") as refused:
        await client.create_firewall_rule(SITE, acls._rule())
    assert not isinstance(refused.value, OmadaUnsettledWriteError), "a refusal, nothing made"
    assert fake.rules == {}

    networks = {"destinationType": 0, "destinationIds": ["net-2"]}
    made = await client.create_firewall_rule(SITE, acls._rule(**networks))
    with pytest.raises(OmadaApiError, match="takes only networks"):
        await client.update_firewall_rule(
            SITE, made["id"], {"destinationType": 1, "destinationIds": ["grp-1"]}
        )
    assert fake.rules[made["id"]]["destinationType"] == 0


class Route5(routes.FakeStaticRouteController):
    def __init__(self) -> None:
        super().__init__()
        self.takes_no_hop = True

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if isinstance(body, dict) and body.get("nextHopIp") == "":
            return _err(-1001, "Parameter [nextHopIp] Invalid.\n")
        return super().write(method, path, body)


async def test_an_interface_route_is_sent_without_a_next_hop(monkeypatch):
    fake = Route5()
    _install(monkeypatch, fake)  # type: ignore[arg-type]
    client = (await _adapter())._client
    client._controller_version = "5.15.24.18"
    by_wan = {"routeType": 1, "interfaceId": routes.WAN}

    await client.create_static_route(SITE, {**routes._hop(nextHopIp=""), **by_wan})
    assert "nextHopIp" not in fake.sent[-1][2]

    await client.create_static_route(
        SITE, {**routes._hop(name="hop", destinations=["10.78.0.0/16"])}
    )
    await client.update_static_route(SITE, "sr-2", by_wan)
    assert "nextHopIp" not in fake.sent[-1][2]


async def test_a_next_hop_left_on_an_interface_route_is_a_failure(monkeypatch):
    class KeepsHop(routes.FakeStaticRouteController):
        def write(self, method: str, path: str, body: Any) -> httpx.Response:
            answer = super().write(method, path, body)
            for row in self.routes.values():
                row["nextHopIp"] = "192.0.2.1"
            return answer

    _install(monkeypatch, KeepsHop())  # type: ignore[arg-type]
    client = (await _adapter())._client
    await client.create_static_route(SITE, routes._hop())

    with pytest.raises(OmadaApiError, match="did not keep: nextHopIp"):
        await client.update_static_route(SITE, "sr-1", {"routeType": 1, "interfaceId": routes.WAN})
